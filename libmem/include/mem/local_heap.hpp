// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// A heap for one owner at a time: an interpreter's cells, a parser's nodes, anything that allocates and frees small
// objects by the million under one lock or on one thread. No atomics, so a pop is a few instructions, and built so
// that a process that runs for months does not shred:
//
//   * Segments of 2 MiB (aligned to their size) are cut into 64 KiB blocks; a block serves one size class, so objects
//     of one size stay together, and a pointer finds its block with a mask. Slots are carved on demand, so a block
//     touches no page it does not use.
//   * Each block has its own free list and the class fills one block at a time. Allocation therefore concentrates on
//     the blocks already in use, while blocks nothing is allocated from drain, and a block that drains goes back to
//     the heap at once, for any class to take. A free list threaded across blocks never lets go like that.
//   * deallocate never makes a system call. trim() is where memory goes back to the OS: pages of idle blocks beyond a
//     small reserve, and segments with nothing live in them. It costs the number of partly free segments, not the
//     number of objects.
//   * A request above kMaxSmall goes to a SizeClassPool, or straight to the OS past that pool's largest class.
//
// The caller passes the size back to deallocate: it knows it, and a header per object would cost more than the rest of
// this file saves. Not thread safe; hold a lock, or use one heap per thread. Blocks may move between threads with the
// usual happens-before of that lock.
#pragma once

#include <cstddef>
#include <cstdint>
#include <new>

#include "base/platform.hpp"
#include "mem/size_class_pool.hpp"

#if defined(_MSC_VER)
#include <intrin.h>
#endif
#if defined(__SANITIZE_ADDRESS__)
#define MEM_LOCAL_HEAP_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define MEM_LOCAL_HEAP_ASAN 1
#endif
#endif
#if defined(MEM_LOCAL_HEAP_ASAN)
#include <sanitizer/asan_interface.h>
#endif

namespace mem {

class LocalHeap {
public:
    static constexpr std::size_t kGranule = 16;
    static constexpr std::size_t kMaxSmall = 8192;
    static constexpr std::size_t kBlockBytes = std::size_t{64} << 10;
    static constexpr std::size_t kSegmentBytes = std::size_t{2} << 20;

    struct Options {
        SizeClassPool* large = nullptr;     // serves requests above kMaxSmall; null = SizeClassPool::global()
        std::size_t minIdleBlocks = 16;     // idle blocks whose pages trim() always leaves resident
        unsigned idleFraction = 8;          // ... or 1/this of the blocks in use, whichever is more
        void* owner = nullptr;              // what ownerOf returns for a small slot of this heap
        std::size_t hugeAfter = 0;          // segments mapped before the next ones ask for huge pages; 0 = never
    };

    struct Stats {
        std::uint64_t mappedBytes = 0;      // address space of the segments
        std::uint64_t committedBytes = 0;   // blocks in use, plus idle blocks whose pages are still resident
        std::uint64_t largeBytes = 0;       // requested from the large pool and not yet returned
        std::uint64_t blocksInUse = 0;
        std::uint64_t idleBlocks = 0;       // resident and free for any class
        std::uint64_t segments = 0;
    };

    LocalHeap() : LocalHeap(Options{}) {}
    explicit LocalHeap(Options options);
    ~LocalHeap();
    LocalHeap(const LocalHeap&) = delete;
    LocalHeap& operator=(const LocalHeap&) = delete;

    // 16-byte aligned. Throws std::bad_alloc when the OS or the large pool refuses.
    BASE_ALWAYS_INLINE void* allocate(std::size_t bytes) {
        if (BASE_UNLIKELY(bytes - 1 >= kMaxSmall))  // 0 wraps around, and is handled as a large request
            return allocateLarge(bytes);
        Class& cls = classes_[classOf(bytes)];
        Block* block = cls.current;
        if (Slot* slot = block->free) {
            block->free = slot->next;
            ++block->live;
            unpoison(slot, block->slotBytes);
            return slot;
        }
        if (block->bump != block->end) {
            void* slot = block->bump;
            block->bump += block->slotBytes;
            ++block->live;
            return slot;
        }
        return allocateSlow(cls);
    }

    // A request above kMaxSmall made smaller where it is, to hold at least `newBytes` (also above kMaxSmall): what to pass
    // to deallocate from now on, or 0 when it stays as it was (a class the pool cannot shrink in place, or nothing to give
    // back). Pages past the new end go back to the OS; the object never moves.
    std::size_t shrinkLarge(void* p, std::size_t bytes, std::size_t newBytes) noexcept;

    // `bytes` is what was passed to allocate. Never makes a system call for a small request.
    BASE_ALWAYS_INLINE void deallocate(void* p, std::size_t bytes) noexcept {
        if (BASE_UNLIKELY(bytes - 1 >= kMaxSmall)) {
            deallocateLarge(p, bytes);
            return;
        }
        Block* block = blockOf(p);
        const bool wasFull = !block->free && block->bump == block->end;
        auto* slot = static_cast<Slot*>(p);
        slot->next = block->free;
        block->free = slot;
        poison(static_cast<char*>(p) + sizeof(Slot), block->slotBytes - sizeof(Slot));
        --block->live;
        if (BASE_UNLIKELY(wasFull || block->live == 0))
            blockChanged(block, wasFull);
    }

    // Gives memory back to the OS; see above. Call at a point where a few system calls do not matter.
    void trim() noexcept;
    Stats stats() const noexcept;
    // Calls visit(context, slot) for every small slot handed out and not given back, block by block, so in address order
    // within a block. Requests above kMaxSmall are not in blocks and are not seen. Nothing may be allocated or freed while
    // it runs. Costs the blocks in use plus their free slots: an owner that wants to enumerate what it has needs no list
    // of its own, and no space in each object for one.
    void forEachSlot(void (*visit)(void* context, void* slot), void* context) const;
    // The owner this heap was made with, for a small slot (a request of at most kMaxSmall) it handed out: a mask and a
    // load, so a cell need not carry a pointer back to whatever owns it. A larger request has no block; ask the owner.
    static void* ownerOf(const void* p) noexcept { return blockOf(const_cast<void*>(p))->owner; }
    // The usable size of a request: what a slot really holds.
    static std::size_t usableSize(std::size_t bytes) noexcept { return bytes && bytes <= kMaxSmall ? slotBytesOf(classOf(bytes)) : bytes; }

private:
    struct Slot {
        Slot* next;
    };
    struct Segment;
    struct Block {
        Slot* free = nullptr;
        char* bump = nullptr;      // slots not carved yet: [bump, end)
        char* end = nullptr;
        Block* prev = nullptr;     // partial list of the class
        Block* next = nullptr;
        std::uint32_t live = 0;
        std::uint32_t slotBytes = 0;
        std::uint32_t cls = 0;
        void* owner = nullptr;
    };
    static_assert(sizeof(Block) <= 64, "a block's header must stay on one cache line");
    static constexpr std::size_t kBlockHeader = 64;

public:
    // For a code generator that pops a slot itself, which is all allocate does while the current block has a free slot or
    // one not yet carved:
    //   block = *currentBlockOf(bytes); slot = block->free;
    //   if (slot) block->free = *(void**)slot;
    //   else if (block->bump != block->end) { slot = block->bump; block->bump += block->slotBytes (32 bits); }
    //   else call allocate instead;
    //   ++block->live   (32 bits)
    // The place stays where it is for as long as the heap does, and what is in it changes.
    static constexpr bool kCanPopInline =
#if defined(MEM_LOCAL_HEAP_ASAN)
        false;  // a slot has to be unpoisoned
#else
        true;
#endif
    static constexpr std::size_t kBlockFreeOffset = offsetof(Block, free);
    static constexpr std::size_t kBlockLiveOffset = offsetof(Block, live);
    static constexpr std::size_t kBlockBumpOffset = offsetof(Block, bump);
    static constexpr std::size_t kBlockEndOffset = offsetof(Block, end);
    static constexpr std::size_t kBlockSlotBytesOffset = offsetof(Block, slotBytes);
    Block* const* currentBlockOf(std::size_t bytes) const noexcept { return &classes_[classOf(bytes)].current; }

    // Frees many small slots with one update of a block per run of slots in it. A deallocate reads and writes the block's
    // free list and its count, so each one of a row waits on the one before; a run keeps both in registers. Use it for
    // a sweep. `add` each slot (a request of at most kMaxSmall: the block knows its size), then `flush`; the destructor
    // flushes too. Nothing else may be allocated from or freed to the heap between the first `add` and the flush.
    class FreeRun {
    public:
        explicit FreeRun(LocalHeap& heap) noexcept : heap_(heap) {}
        ~FreeRun() { flush(); }
        FreeRun(const FreeRun&) = delete;
        FreeRun& operator=(const FreeRun&) = delete;
        BASE_ALWAYS_INLINE void add(void* p) noexcept {
            Block* block = blockOf(p);
            if (BASE_UNLIKELY(block != block_)) {
                flush();
                block_ = block;
                head_ = block->free;
                wasFull_ = !block->free && block->bump == block->end;
            }
            auto* slot = static_cast<Slot*>(p);
            slot->next = head_;
            head_ = slot;
            ++count_;
            poison(static_cast<char*>(p) + sizeof(Slot), block->slotBytes - sizeof(Slot));
        }
        void flush() noexcept {
            if (!block_)
                return;
            block_->free = head_;
            block_->live -= count_;
            if (BASE_UNLIKELY(wasFull_ || block_->live == 0))
                heap_.blockChanged(block_, wasFull_);
            block_ = nullptr;
            count_ = 0;
        }

    private:
        LocalHeap& heap_;
        Block* block_ = nullptr;
        Slot* head_ = nullptr;
        std::uint32_t count_ = 0;
        bool wasFull_ = false;
    };

private:
    static constexpr std::size_t kClassCount = 48;  // 32 at 16-byte steps up to 512, then four per doubling

    struct Class {
        Block* current;            // never null: an empty sentinel when the class has no block
        Block* partial = nullptr;  // other blocks with a free slot, most recently freed into first
    };

    static BASE_ALWAYS_INLINE unsigned highestBit(std::size_t n) noexcept {
#if defined(_MSC_VER)
        unsigned long index = 0;
        _BitScanReverse64(&index, n);
        return static_cast<unsigned>(index);
#else
        return 63u - base::countLeadingZeros(n);
#endif
    }
    static BASE_ALWAYS_INLINE std::size_t classOf(std::size_t bytes) noexcept {
        if (BASE_LIKELY(bytes <= 512))
            return (bytes + kGranule - 1) / kGranule - 1;
        const std::size_t n = bytes - 1;
        const unsigned msb = highestBit(n);
        return 32 + (msb - 9) * 4 + ((n >> (msb - 2)) & 3);
    }
    static constexpr std::size_t slotBytesOf(std::size_t cls) noexcept {
        if (cls < 32)
            return (cls + 1) * kGranule;
        const std::size_t step = cls - 32;
        return (5 + step % 4) << (9 + step / 4 - 2);
    }
    static BASE_ALWAYS_INLINE Block* blockOf(void* p) noexcept {
        return reinterpret_cast<Block*>(reinterpret_cast<std::uintptr_t>(p) & ~(std::uintptr_t{kBlockBytes} - 1));
    }
    static BASE_ALWAYS_INLINE void poison(void* p, std::size_t bytes) noexcept {
#if defined(MEM_LOCAL_HEAP_ASAN)
        __asan_poison_memory_region(p, bytes);
#else
        (void)p, (void)bytes;
#endif
    }
    static BASE_ALWAYS_INLINE void unpoison(void* p, std::size_t bytes) noexcept {
#if defined(MEM_LOCAL_HEAP_ASAN)
        __asan_unpoison_memory_region(p, bytes);
#else
        (void)p, (void)bytes;
#endif
    }

    void* allocateSlow(Class& cls);
    void* allocateLarge(std::size_t bytes);
    void deallocateLarge(void* p, std::size_t bytes) noexcept;
    void blockChanged(Block* block, bool wasFull) noexcept;
    Block* takeBlock(std::size_t cls);
    void releaseBlock(Block* block) noexcept;
    void unlinkPartial(Class& cls, Block* block) noexcept;
    void pushPartial(Class& cls, Block* block) noexcept;
    Segment* mapSegment();
    void unmapSegment(Segment* segment) noexcept;

    Class classes_[kClassCount];
    Options options_;
    SizeClassPool* large_;
    Segment* segments_ = nullptr;      // every segment
    Segment* withFree_ = nullptr;      // the segments that have a free block
    std::uint64_t segmentCount_ = 0;
    std::uint64_t blocksInUse_ = 0;
    std::uint64_t idleResident_ = 0;
    std::uint64_t largeBytes_ = 0;
};

}  // namespace mem
