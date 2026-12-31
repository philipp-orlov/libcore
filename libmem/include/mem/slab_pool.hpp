// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Fixed-size blocks carved from large aligned slabs.
//
//  * Slabs are mapped with sys::vmMapAligned, aligned to their own size, so the slab of any pointer is found with a
//    mask. A fixed-size lock-free hash of slab bases (allocated once, outside the heap) says which masked addresses
//    really are slabs, so a foreign pointer is rejected without being dereferenced.
//  * Every slab header carries a bitmap of allocated blocks: a double free or a pointer into the middle of a block
//    is detected in all builds, never corrupts the free list, and is reported through Hooks.
//  * The free list is threaded through the first 8 bytes of free blocks; per-shard locks, thread -> shard by a
//    thread_local round-robin id; an empty shard steals a batch from a sibling before it maps another slab.
//  * Nothing here allocates from the process heap after construction, and no syscall runs under a lock.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>

#include "mem/hooks.hpp"
#include "mem/stats.hpp"

namespace mem {

// Slabs of one size for several pools, mapped 16 at a time: pools of many block sizes that take a slab or two each
// then cost one mapping call for every 16 slabs. A pool unmaps the slabs it took; the source unmaps what it has not
// given out. It must outlive the pools.
class SlabSource {
public:
    explicit SlabSource(std::size_t slabBytes) noexcept : slabBytes_(slabBytes) {}
    ~SlabSource();
    SlabSource(const SlabSource&) = delete;
    SlabSource& operator=(const SlabSource&) = delete;

    std::size_t slabBytes() const noexcept { return slabBytes_; }
    // Zero-filled memory of slabBytes(), aligned to slabBytes(), or nullptr when the OS refuses.
    void* take() noexcept;
    // A slab that nothing uses any more: its pages go back to the OS, and take() hands it out again (not zero-filled
    // where the OS keeps what a discarded page had).
    void give(void* slab) noexcept;

private:
    const std::size_t slabBytes_;
    std::mutex mu_;
    unsigned char* at_ = nullptr;
    unsigned char* end_ = nullptr;
    void** free_ = nullptr;        // the slabs given back, in a mapping of their own (no malloc)
    std::size_t freeCount_ = 0, freeRoom_ = 0, freeBytes_ = 0;
};

struct SlabPoolOptions {
    std::size_t blockBytes = 256;          // multiple of 64, or 16, 32 or 48
    std::size_t slabBytes = 256u << 10;    // power of two, >= 16 * blockBytes
    unsigned shards = 16;
    std::size_t maxSlabs = 1024;           // registry capacity: a hard cap on slabs of this pool
    std::size_t maxBytes = 0;              // 0 = unlimited; counted on `shared` (or on the pool's own counters)
    unsigned threadCacheBlocks = 8;        // blocks cached per thread (0 = off, max 32): the lock-free fast path
    bool verifyBlocks = true;              // bitmap + registry checks on every acquire/release (double free, foreign pointer)
    bool scrubOnRelease = false;           // zero released blocks (tenant isolation)
    Hooks hooks{};
    std::atomic<std::uint64_t>* sharedMapped = nullptr;  // mapped-bytes quota counter shared with a parent pool
    SlabSource* source = nullptr;          // where slabs come from when its slabBytes() is this pool's; null: mapped one by one
    // Zero-filled memory for the slab registry, SlabPool::registryEntries(maxSlabs) entries, that outlives the pool
    // (a parent with many pools maps all of them at once); null: the pool maps its own.
    std::atomic<std::uintptr_t>* registry = nullptr;
    const char* name = "slab";
};

class SlabPool {
public:
    explicit SlabPool(const SlabPoolOptions& options);
    ~SlabPool();
    SlabPool(const SlabPool&) = delete;
    SlabPool& operator=(const SlabPool&) = delete;

    // Returns a block of blockBytes() bytes, 64-byte aligned (16-byte aligned for a block under 64 bytes), or nullptr
    // when sealed/over quota/out of memory.
    void* tryAcquire() noexcept;
    // Returns false (and reports misuse) for a pointer this pool does not own, a pointer not at a block start, or
    // a block that is not currently allocated; the pointer is left alone in that case.
    bool release(void* p) noexcept;

    // No new slabs from now on (existing free blocks keep being served).
    void seal() noexcept { sealed_.store(true, std::memory_order_release); }
    bool sealed() const noexcept { return sealed_.load(std::memory_order_acquire); }
    // Maps slabs until at least `blocks` blocks are free. Returns false if it could not.
    bool prewarm(std::size_t blocks) noexcept;
    // Returns the pages of free blocks to the OS, keeping each block's first page (it holds the free-list link). The
    // blocks stay in the pool and fault back in on use. No effect for blocks under two system pages. Returns the
    // bytes offered back. Blocks in thread caches are skipped.
    std::size_t trimFree() noexcept;
    // For blocks under two pages, which trimFree leaves alone: once at least 1 MiB of blocks has come back since the last
    // call, the pages that hold only free blocks go back to the OS. Their blocks leave the shared lists (the lists are
    // made again of the others, whose blocks hold them) and are handed out again, zero-filled, before a slab is mapped.
    // The lists are taken out meanwhile (no shard lock is held across a syscall). Blocks in thread caches keep their
    // pages. A slab of any block size with every block it handed out free again leaves the pool whole (to the
    // SlabSource, or unmapped), unless the pool is sealed. Returns the bytes given back.
    std::size_t trimPages() noexcept;

    // Gives the blocks in this thread's caches, of every pool, back to the shared lists: for a thread about to sleep.
    static void flushAllThisThread() noexcept;

    std::size_t blockBytes() const noexcept { return blockBytes_; }
    std::size_t blocksPerSlab() const noexcept { return blocksPerSlab_; }
    bool owns(const void* p) const noexcept;
    // Entries of the slab registry of a pool with this maxSlabs (see SlabPoolOptions::registry).
    static std::size_t registryEntries(std::size_t maxSlabs) noexcept;
    // Exact for every counter except peakBlocksInUse, which is sampled when thread caches refill or flush (it is
    // within threads x threadCacheBlocks of the true peak).
    Stats stats() const noexcept;
    std::size_t slabCount() const noexcept { return slabs_.load(std::memory_order_relaxed); }

public:
    struct ThreadSlot;                  // implementation detail of the per-thread cache
    struct ThreadCacheAccess;
private:
    struct Slab;
    struct alignas(64) Shard {
        std::mutex mu;
        // Free blocks in batches: each batch is a free block that holds the addresses of the others (`FreeBatch`), so a
        // refill reads one block per batch rather than following a list through every block, a cache miss each, one
        // after the other, in blocks that have mostly gone cold.
        void* freeHead = nullptr;
        std::size_t freeCount = 0;
        Slab* carve = nullptr;     // slab being handed out front to back
        Slab* reserve = nullptr;   // fully fresh slabs that arrived while carve still had room
    };

    Slab* slabOf(const void* p) const noexcept;
    bool registryInsert(Slab* s) noexcept;
    void registryErase(const Slab* s) noexcept;    // growMu_ held
    bool unused(Slab* s) noexcept;                 // trimPages: every block handed out is free; no more are carved then
    Slab* mapSlab() noexcept;
    void* takeFromCarve(Shard& sh) noexcept;       // sh.mu held
    void* steal(unsigned self, bool blocking) noexcept;
    std::size_t takeBatch(unsigned shard, void** out, std::size_t want) noexcept;
    std::size_t refillBatch(void** out, std::size_t want) noexcept;   // free list, carve, steal, then a new slab
    void pushToShard(void* const* blocks, std::size_t count) noexcept;
    std::size_t popFree(Shard& sh, void** out, std::size_t want) noexcept;   // sh.mu held
    std::size_t takeTrimmed(void** out, std::size_t want) noexcept;   // blocks trimPages took off the lists
    std::size_t batchRoom() const noexcept;   // how many other blocks' addresses one free block can hold
    bool markAllocated(void* p) noexcept;          // sets the block's bit; false = corruption
    bool clearAllocated(void* p) noexcept;         // validates the pointer and clears the bit; false = misuse
    void sampleInUse(ThreadSlot& slot) noexcept;   // folds the slot's counters into the peak sample
    ThreadSlot& bind() noexcept;
    unsigned shardIndex() const noexcept;

    const std::size_t blockBytes_, slabBytes_, blocksPerSlab_, firstBlockOffset_, bitmapWords_;
    const unsigned shardCount_;
    const std::size_t maxSlabs_, maxBytes_;
    const bool scrub_;
    const bool verify_;
    const Hooks hooks_;
    const char* const name_;
    std::unique_ptr<Shard[]> shards_;

    std::atomic<std::uintptr_t>* registry_ = nullptr;  // set in the constructor, never changes   // open-addressing hash of slab bases
    std::size_t registryMask_ = 0, registryBytes_ = 0;   // registryBytes_ 0: the registry is the caller's
    std::mutex growMu_;                                 // serialises slab creation + registry insertion
    std::atomic<std::size_t> slabs_{0};
    std::atomic<bool> sealed_{false};
    std::atomic<std::uint64_t> pushedSinceTrim_{0};   // blocks put on the shared lists since trimPages last ran
    std::atomic<std::uint64_t> lastStayed_{0};        // blocks the last trimPages left on the lists
    std::mutex trimMu_;                               // one trimPages at a time (it owns the slabs' scratch bitmaps)
    std::mutex trimmedMu_;                            // the trimmed blocks: their bitmaps and the list of their slabs
    std::atomic<Slab*> trimmedHead_{nullptr};

    // Slow-path counters (shared across threads) and the per-thread cache bookkeeping.
    Counters counters_;
    std::atomic<std::uint64_t> ownMapped_{0};
    std::atomic<std::uint64_t>* mapped_;
    const unsigned cacheBlocks_;
    const std::uint64_t gen_;                // unique for the life of the process; a stale thread slot never matches
    SlabSource* const source_;               // null: slabs are mapped one by one
    ThreadSlot* slotHead_ = nullptr;         // registered thread slots, guarded by the global cache mutex
    std::atomic<std::int64_t> retiredInUse_{0};     // acquires - releases of threads that have exited
    std::atomic<std::uint64_t> retiredAcquires_{0}, retiredReleases_{0};
    std::atomic<std::int64_t> syncedInUse_{0};      // in-use as of the last refill/flush, for the peak sample
};

}  // namespace mem
