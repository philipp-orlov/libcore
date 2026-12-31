// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "mem/slab_pool.hpp"

#include <algorithm>
#include <cstring>
#include <new>

#include "base/platform.hpp"
#include "base/status.hpp"
#include "sys/vm.hpp"

namespace mem {

namespace {
constexpr std::uint64_t kSlabMagic = 0x534c41424d454d31ull;  // "SLABMEM1"
constexpr std::uintptr_t kRegistryGone = 1;   // a registry entry whose slab has left: probes go on past it
constexpr std::size_t kStealBatch = 16;
constexpr unsigned kSlots = 64;       // thread-local cache slots (pool generation % kSlots)
constexpr unsigned kMaxMag = 32;      // upper bound of options.threadCacheBlocks

std::atomic<unsigned> g_nextThreadId{0};
unsigned threadId() noexcept {
    static thread_local const unsigned id = g_nextThreadId.fetch_add(1, std::memory_order_relaxed);
    return id;
}

std::atomic<std::uint64_t> g_nextGeneration{1};

// Guards slot registration, retirement and pool destruction. Taken on a thread's first use of a pool, when a slot is
// taken over, when a thread exits, when stats are read and when a pool is destroyed: never on the fast path.
std::mutex& cacheMutex() {
    static std::mutex* m = new std::mutex;  // leaked on purpose: thread-exit hooks may run during static destruction
    return *m;
}

constexpr bool isPow2(std::size_t v) { return v && !(v & (v - 1)); }
constexpr std::size_t bitmapWordsFor(std::size_t blocks) { return (blocks + 63) / 64; }
}  // namespace

struct SlabPool::Slab {
    std::uint64_t magic;
    std::uint32_t blockBytes;
    std::uint32_t blockCount;
    std::uint32_t carved;     // blocks handed out at least once; guarded by the owning shard's mutex
    std::uint32_t trimmed;    // blocks whose pages trimPages gave back, not on any list (trimmedMu_)
    Slab* nextReserve;
    Slab* nextTrimmed;        // the pool's slabs with trimmed blocks (trimmedMu_)
    Slab* nextTouched;        // trimPages' own list of the slabs it trims blocks of, for the one call
    bool onTrimmedList;
    bool touched;
    bool reclaim;             // trimPages: this call takes the slab out of the pool (trimMu_)
    std::uint32_t freeNow;    // trimPages: blocks of it on the lists this call took (trimMu_)
    Slab* nextSeen;           // trimPages' list of the slabs that have free blocks
    // Three bitmaps of bitmapWords entries each (the header is sized for them): the allocated flags; trimPages' marks
    // (scratch, trimMu_); the trimmed blocks (trimmedMu_).
    std::atomic<std::uint64_t> bits[1];
};

// One per (thread, pool). Written only by its thread, except `dead` (pool destructor) and the list links (cacheMutex).
struct alignas(64) SlabPool::ThreadSlot {
    SlabPool* pool = nullptr;
    std::uint64_t gen = 0;
    std::atomic<bool> dead{false};
    std::atomic<std::uint64_t> acquires{0}, releases{0};
    std::uint64_t syncedAcquires = 0, syncedReleases = 0;
    unsigned count = 0;
    void* items[kMaxMag];
    ThreadSlot* next = nullptr;
    ThreadSlot* prev = nullptr;
};

struct SlabPool::ThreadCacheAccess {
    // cacheMutex held. Folds a slot's counters into its pool, returns its cached blocks, unlinks it.
    static void retire(ThreadSlot& s) noexcept {
        SlabPool* p = s.pool;
        if (p && !s.dead.load(std::memory_order_acquire)) {
            const std::uint64_t acq = s.acquires.load(std::memory_order_relaxed), rel = s.releases.load(std::memory_order_relaxed);
            p->retiredAcquires_.fetch_add(acq, std::memory_order_relaxed);
            p->retiredReleases_.fetch_add(rel, std::memory_order_relaxed);
            p->retiredInUse_.fetch_add(static_cast<std::int64_t>(acq) - static_cast<std::int64_t>(rel), std::memory_order_relaxed);
            if (s.count)
                p->pushToShard(s.items, s.count);
            if (s.prev) s.prev->next = s.next; else p->slotHead_ = s.next;
            if (s.next) s.next->prev = s.prev;
        }
        s.pool = nullptr;
        s.gen = 0;
        s.count = 0;
        s.acquires.store(0, std::memory_order_relaxed);
        s.releases.store(0, std::memory_order_relaxed);
        s.syncedAcquires = s.syncedReleases = 0;
        s.dead.store(false, std::memory_order_relaxed);
        s.next = s.prev = nullptr;
    }
};

namespace {
thread_local bool t_cacheGone = false;   // see below
}

namespace {
struct ThreadCache {
    SlabPool::ThreadSlot slots[kSlots];
    ~ThreadCache() {
        std::lock_guard<std::mutex> g(cacheMutex());
        t_cacheGone = true;
        for (SlabPool::ThreadSlot& s : slots)
            if (s.pool)
                SlabPool::ThreadCacheAccess::retire(s);
    }
};
thread_local ThreadCache t_cache;
// Set when this thread's cache has been torn down. Other thread-exit destructors (a thread_local holding a pooled
// buffer, a task object destroyed late) may still release blocks after that; they must not re-bind a slot that
// nothing would ever retire. Plain bool: constant-initialised, trivially destructible, valid to the end of the thread.
}  // namespace

SlabPool::SlabPool(const SlabPoolOptions& o)
    : blockBytes_(o.blockBytes),
      slabBytes_(o.slabBytes),
      blocksPerSlab_([&] {
          // Blocks of a page or more start on a page, so that a free one has whole pages to give back.
          const std::size_t align = o.blockBytes >= sys::pageSize() ? sys::pageSize() : std::size_t{64};
          std::size_t blocks = o.slabBytes / o.blockBytes;
          for (;;) {
              const std::size_t header = (offsetof(Slab, bits) + 24 * bitmapWordsFor(blocks) + align - 1) & ~(align - 1);
              if (header + blocks * o.blockBytes <= o.slabBytes)
                  return blocks;
              --blocks;
          }
      }()),
      firstBlockOffset_([&] {
          const std::size_t align = o.blockBytes >= sys::pageSize() ? sys::pageSize() : std::size_t{64};
          return (offsetof(Slab, bits) + 24 * bitmapWordsFor(blocksPerSlab_) + align - 1) & ~(align - 1);
      }()),
      bitmapWords_(bitmapWordsFor(blocksPerSlab_)),
      shardCount_(o.shards ? o.shards : 1),
      maxSlabs_(o.maxSlabs ? o.maxSlabs : 1),
      maxBytes_(o.maxBytes),
      scrub_(o.scrubOnRelease),
      verify_(o.verifyBlocks),
      hooks_(o.hooks),
      name_(o.name),
      mapped_(o.sharedMapped ? o.sharedMapped : &ownMapped_),
      cacheBlocks_(std::min<unsigned>(o.threadCacheBlocks, kMaxMag)),
      gen_(g_nextGeneration.fetch_add(1, std::memory_order_relaxed)),
      source_(o.source && o.source->slabBytes() == o.slabBytes ? o.source : nullptr) {
    if (o.blockBytes == 0 || o.blockBytes % (o.blockBytes < 64 ? 16 : 64) != 0)
        throw base::Error(base::Code::InvalidArgument, "SlabPool: blockBytes must be a multiple of 64, or 16, 32 or 48");
    if (!isPow2(o.slabBytes) || o.slabBytes < o.blockBytes * 16 || o.slabBytes < sys::pageSize())
        throw base::Error(base::Code::InvalidArgument, "SlabPool: slabBytes must be a power of two >= 16 blocks");
    shards_.reset(new Shard[shardCount_]);
    // The slab registry: virtual memory only; untouched pages cost nothing until slabs are registered.
    const std::size_t cap = registryEntries(maxSlabs_);
    registryMask_ = cap - 1;
    if (o.registry) {
        registry_ = o.registry;
        return;
    }
    const sys::VmRegion r = sys::vmMap(cap * sizeof(std::atomic<std::uintptr_t>));
    registry_ = static_cast<std::atomic<std::uintptr_t>*>(r.base);  // zero filled: all empty
    registryBytes_ = r.bytes;
}

std::size_t SlabPool::registryEntries(std::size_t maxSlabs) noexcept {
    std::size_t cap = 16;
    while (cap < (maxSlabs ? maxSlabs : 1) * 2)
        cap <<= 1;
    return cap;
}

SlabSource::~SlabSource() {
    for (std::size_t i = 0; i < freeCount_; ++i)
        sys::vmUnmap(free_[i], slabBytes_);
    if (free_)
        sys::vmUnmap(free_, freeBytes_);
    if (at_ < end_)
        sys::vmUnmap(at_, static_cast<std::size_t>(end_ - at_));
}

void* SlabSource::take() noexcept {
#if defined(_WIN32)
    return sys::tryVmMapAligned(slabBytes_, slabBytes_).base;   // a part of a mapping cannot be released there
#else
    constexpr std::size_t kSlabsPerMapping = 16;
    std::lock_guard<std::mutex> g(mu_);
    if (freeCount_)
        return free_[--freeCount_];
    if (at_ == end_) {
        const sys::VmRegion r = sys::tryVmMapAligned(kSlabsPerMapping * slabBytes_, slabBytes_);
        if (!r.base)
            return sys::tryVmMapAligned(slabBytes_, slabBytes_).base;   // short of address space: one, if that still fits
        // Slabs are touched a block at a time: no huge page for a block of 64 bytes (a slab mapped alone is too small for one).
        sys::vmAdviseNoHuge(r.base, r.bytes);
        at_ = static_cast<unsigned char*>(r.base);
        end_ = at_ + r.bytes;
    }
    void* slab = at_;
    at_ += slabBytes_;
    return slab;
#endif
}

void SlabSource::give(void* slab) noexcept {
#if defined(_WIN32)
    sys::vmUnmap(slab, slabBytes_);   // (each is a mapping of its own there)
#else
    sys::vmDiscard(slab, slabBytes_);
    std::lock_guard<std::mutex> g(mu_);
    if (freeCount_ == freeRoom_) {
        const sys::VmRegion more = sys::tryVmMap(freeBytes_ ? freeBytes_ * 2 : sys::pageSize());
        if (!more.base) {
            sys::vmUnmap(slab, slabBytes_);
            return;
        }
        if (free_) {
            std::memcpy(more.base, free_, freeCount_ * sizeof(void*));
            sys::vmUnmap(free_, freeBytes_);
        }
        free_ = static_cast<void**>(more.base);
        freeBytes_ = more.bytes;
        freeRoom_ = more.bytes / sizeof(void*);
    }
    free_[freeCount_++] = slab;
#endif
}

SlabPool::~SlabPool() {
    {
        // Threads that still hold a slot for this pool will find it dead and drop their cached pointers.
        std::lock_guard<std::mutex> g(cacheMutex());
        for (ThreadSlot* s = slotHead_; s; s = s->next)
            s->dead.store(true, std::memory_order_release);
        slotHead_ = nullptr;
    }
    for (std::size_t i = 0; i <= registryMask_; ++i) {
        const std::uintptr_t base = registry_[i].load(std::memory_order_relaxed);
        if (base > kRegistryGone) {
            sys::vmUnmap(reinterpret_cast<void*>(base), slabBytes_);
            counters_.unmapCalls.fetch_add(1, std::memory_order_relaxed);
            counters_.mappedBytes.fetch_sub(slabBytes_, std::memory_order_relaxed);
            mapped_->fetch_sub(slabBytes_, std::memory_order_relaxed);
        }
    }
    if (registryBytes_)
        sys::vmUnmap(registry_, registryBytes_);
}

void SlabPool::flushAllThisThread() noexcept {
    if (t_cacheGone)
        return;
    std::lock_guard<std::mutex> g(cacheMutex());   // no pool goes while its blocks are handed back
    for (ThreadSlot& s : t_cache.slots) {
        if (!s.pool || s.count == 0)
            continue;
        if (!s.dead.load(std::memory_order_acquire)) {
            s.pool->sampleInUse(s);
            s.pool->pushToShard(s.items, s.count);
        }
        s.count = 0;
    }
}

unsigned SlabPool::shardIndex() const noexcept { return threadId() % shardCount_; }

SlabPool::Slab* SlabPool::slabOf(const void* p) const noexcept {
    const auto base = reinterpret_cast<std::uintptr_t>(p) & ~(slabBytes_ - 1);
    std::size_t i = static_cast<std::size_t>((base / slabBytes_) * 0x9E3779B97F4A7C15ull >> 20) & registryMask_;
    // (Bounded: entries of slabs that left are not empty again.)
    for (std::size_t probes = 0; probes <= registryMask_; ++probes) {
        const std::uintptr_t v = registry_[i].load(std::memory_order_acquire);
        if (v == base)
            return reinterpret_cast<Slab*>(base);
        if (v == 0)
            break;
        i = (i + 1) & registryMask_;
    }
    return nullptr;
}

bool SlabPool::owns(const void* p) const noexcept { return slabOf(p) != nullptr; }

bool SlabPool::registryInsert(Slab* s) noexcept {
    const auto base = reinterpret_cast<std::uintptr_t>(s);
    std::size_t i = static_cast<std::size_t>((base / slabBytes_) * 0x9E3779B97F4A7C15ull >> 20) & registryMask_;
    while (registry_[i].load(std::memory_order_relaxed) > kRegistryGone)
        i = (i + 1) & registryMask_;
    registry_[i].store(base, std::memory_order_release);
    return true;
}

void SlabPool::registryErase(const Slab* s) noexcept {
    const auto base = reinterpret_cast<std::uintptr_t>(s);
    std::size_t i = static_cast<std::size_t>((base / slabBytes_) * 0x9E3779B97F4A7C15ull >> 20) & registryMask_;
    for (std::size_t probes = 0; probes <= registryMask_; ++probes, i = (i + 1) & registryMask_)
        if (registry_[i].load(std::memory_order_relaxed) == base) {
            registry_[i].store(kRegistryGone, std::memory_order_release);
            return;
        }
}

bool SlabPool::unused(Slab* sl) noexcept {
    for (unsigned k = 0; k < shardCount_; ++k) {
        Shard& sh = shards_[k];
        std::lock_guard<std::mutex> g(sh.mu);
        if (sh.carve != sl)
            continue;
        if (sl->freeNow + sl->trimmed != sl->carved)
            return false;
        sh.carve = nullptr;
        return true;
    }
    // Not being carved: every block has been handed out.
    return sl->carved > 0 && sl->freeNow + sl->trimmed == sl->carved;
}

SlabPool::Slab* SlabPool::mapSlab() noexcept {
    std::lock_guard<std::mutex> grow(growMu_);
    if (sealed_.load(std::memory_order_acquire))
        return nullptr;
    if (slabs_.load(std::memory_order_relaxed) >= maxSlabs_) {
        reportExhausted(hooks_, name_, slabBytes_);
        return nullptr;
    }
    if (maxBytes_ != 0 && mapped_->load(std::memory_order_relaxed) + slabBytes_ > maxBytes_) {
        reportExhausted(hooks_, name_, slabBytes_);
        return nullptr;
    }
    const sys::VmRegion r = source_ ? sys::VmRegion{source_->take(), slabBytes_} : sys::tryVmMapAligned(slabBytes_, slabBytes_);
    if (!r.base)
        return nullptr;
    counters_.mapCalls.fetch_add(1, std::memory_order_relaxed);
    counters_.mappedBytes.fetch_add(slabBytes_, std::memory_order_relaxed);
    mapped_->fetch_add(slabBytes_, std::memory_order_relaxed);
    // (A slab the source had back may hold what it held.)
    std::memset(r.base, 0, firstBlockOffset_);
    auto* s = static_cast<Slab*>(r.base);  // bitmaps clear, carved == 0
    s->magic = kSlabMagic;
    s->blockBytes = static_cast<std::uint32_t>(blockBytes_);
    s->blockCount = static_cast<std::uint32_t>(blocksPerSlab_);
    s->nextReserve = nullptr;
    s->nextTrimmed = nullptr;
    s->nextTouched = nullptr;
    s->onTrimmedList = false;
    s->touched = false;
    s->trimmed = 0;
    registryInsert(s);
    slabs_.fetch_add(1, std::memory_order_relaxed);
    return s;
}

void* SlabPool::takeFromCarve(Shard& sh) noexcept {
    Slab* s = sh.carve;
    if (!s || s->carved >= s->blockCount) {
        if (!sh.reserve)
            return nullptr;
        s = sh.carve = sh.reserve;
        sh.reserve = s->nextReserve;
        s->nextReserve = nullptr;
    }
    unsigned char* base = reinterpret_cast<unsigned char*>(s) + firstBlockOffset_;
    return base + std::size_t{s->carved++} * blockBytes_;
}

void* SlabPool::steal(unsigned self, bool blocking) noexcept {
    for (unsigned k = 1; k < shardCount_; ++k) {
        Shard& other = shards_[(self + k) % shardCount_];
        std::unique_lock<std::mutex> lock(other.mu, std::defer_lock);
        if (blocking)
            lock.lock();
        else if (!lock.try_lock())
            continue;
        if (other.freeCount == 0)
            continue;
        void* taken[kStealBatch];
        const std::size_t n = popFree(other, taken, kStealBatch);
        lock.unlock();
        if (n > 1)
            pushToShard(taken + 1, n - 1);
        return taken[0];
    }
    return nullptr;
}

namespace {
// What a batch of free blocks keeps in the first of them: the next batch, and the addresses of the rest.
struct FreeBatch {
    void* next;
    std::size_t count;
    void* items[1];   // as many as the block has room for
};
}  // namespace

std::size_t SlabPool::batchRoom() const noexcept {
    return (blockBytes_ - offsetof(FreeBatch, items)) / sizeof(void*);
}

void SlabPool::pushToShard(void* const* blocks, std::size_t count) noexcept {
    Shard& sh = shards_[shardIndex()];
    const std::size_t room = batchRoom();
    std::lock_guard<std::mutex> g(sh.mu);
    sh.freeCount += count;
    pushedSinceTrim_.fetch_add(count, std::memory_order_relaxed);
    while (count) {
        // The head batch takes more while it has room: blocks released one at a time would each be a batch, and none free.
        if (auto* head = static_cast<FreeBatch*>(sh.freeHead); head && head->count < room) {
            head->items[head->count++] = *blocks++;
            --count;
            continue;
        }
        // The oldest holds the others: the newest come out first, the most likely to be in the cache still.
        auto* batch = static_cast<FreeBatch*>(blocks[0]);
        const std::size_t held = std::min(room, count - 1);
        batch->next = sh.freeHead;
        batch->count = held;
        for (std::size_t i = 0; i < held; ++i)
            batch->items[i] = blocks[1 + i];
        sh.freeHead = batch;
        blocks += 1 + held;
        count -= 1 + held;
    }
}

std::size_t SlabPool::popFree(Shard& sh, void** out, std::size_t want) noexcept {
    std::size_t n = 0;
    while (n < want && sh.freeHead) {
        auto* batch = static_cast<FreeBatch*>(sh.freeHead);
        while (n < want && batch->count)
            out[n++] = batch->items[--batch->count];
        if (n < want) {
            sh.freeHead = batch->next;
            out[n++] = batch;
        }
    }
    sh.freeCount -= n;
    return n;
}

std::size_t SlabPool::takeBatch(unsigned shard, void** out, std::size_t want) noexcept {
    Shard& sh = shards_[shard];
    std::lock_guard<std::mutex> g(sh.mu);
    std::size_t n = popFree(sh, out, want);
    while (n < want) {
        void* p = takeFromCarve(sh);
        if (!p)
            break;
        out[n++] = p;
    }
    return n;
}

std::size_t SlabPool::refillBatch(void** out, std::size_t want) noexcept {
    const unsigned self = shardIndex();
    std::size_t n = takeBatch(self, out, want);
    if (n)
        return n;
    if (void* p = steal(self, false)) {
        out[0] = p;
        return 1;
    }
    // Before mapping more memory, look properly (waiting for locks) at what other shards have idle: a producer on one
    // thread and a consumer on another must not make the pool grow because a try_lock lost a race.
    if (void* p = steal(self, true)) {
        out[0] = p;
        return 1;
    }
    if (trimmedHead_.load(std::memory_order_relaxed) != nullptr) {   // (a hint; takeTrimmed looks again under its lock)
        if (const std::size_t got = takeTrimmed(out, want))
            return got;
    }
    Slab* fresh = mapSlab();   // syscalls run with no shard lock held
    if (!fresh) {
        counters_.refused.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    {
        Shard& sh = shards_[self];
        std::lock_guard<std::mutex> g(sh.mu);
        fresh->nextReserve = sh.reserve;
        sh.reserve = fresh;
    }
    return takeBatch(self, out, want);
}

bool SlabPool::markAllocated(void* p) noexcept {
    Slab* s = reinterpret_cast<Slab*>(reinterpret_cast<std::uintptr_t>(p) & ~(slabBytes_ - 1));
    const std::size_t idx = (static_cast<unsigned char*>(p) - reinterpret_cast<unsigned char*>(s) - firstBlockOffset_) / blockBytes_;
    const std::uint64_t bit = std::uint64_t{1} << (idx & 63);
    const std::uint64_t old = s->bits[idx >> 6].fetch_or(bit, std::memory_order_acq_rel);
    if (old & bit) {
        counters_.misuse.fetch_add(1, std::memory_order_relaxed);
        reportMisuse(hooks_, "slab free list handed out a block that is already allocated (corruption)");
        return false;
    }
    return true;
}

bool SlabPool::clearAllocated(void* p) noexcept {
    Slab* s = slabOf(p);
    if (!s) {
        counters_.misuse.fetch_add(1, std::memory_order_relaxed);
        reportMisuse(hooks_, "release of a pointer this pool does not own");
        return false;
    }
    const auto off = static_cast<std::size_t>(static_cast<unsigned char*>(p) - reinterpret_cast<unsigned char*>(s));
    if (off < firstBlockOffset_ || (off - firstBlockOffset_) % blockBytes_ != 0) {
        counters_.misuse.fetch_add(1, std::memory_order_relaxed);
        reportMisuse(hooks_, "release of a pointer that is not at the start of a block");
        return false;
    }
    const std::size_t idx = (off - firstBlockOffset_) / blockBytes_;
    if (idx >= blocksPerSlab_) {
        counters_.misuse.fetch_add(1, std::memory_order_relaxed);
        reportMisuse(hooks_, "release of a pointer past the last block of its slab");
        return false;
    }
    const std::uint64_t bit = std::uint64_t{1} << (idx & 63);
    const std::uint64_t old = s->bits[idx >> 6].fetch_and(~bit, std::memory_order_acq_rel);
    if (!(old & bit)) {
        counters_.misuse.fetch_add(1, std::memory_order_relaxed);
        reportMisuse(hooks_, "double free of a pooled block");
        return false;
    }
    return true;
}

SlabPool::ThreadSlot& SlabPool::bind() noexcept {
    ThreadSlot& s = t_cache.slots[gen_ % kSlots];
    if (BASE_LIKELY(s.gen == gen_ && s.pool == this))
        return s;
    std::lock_guard<std::mutex> g(cacheMutex());
    ThreadCacheAccess::retire(s);   // a different (or dead) pool held this slot
    s.pool = this;
    s.gen = gen_;
    s.next = slotHead_;
    s.prev = nullptr;
    if (slotHead_)
        slotHead_->prev = &s;
    slotHead_ = &s;
    return s;
}

void SlabPool::sampleInUse(ThreadSlot& s) noexcept {
    const std::uint64_t acq = s.acquires.load(std::memory_order_relaxed), rel = s.releases.load(std::memory_order_relaxed);
    const std::int64_t delta = static_cast<std::int64_t>(acq - s.syncedAcquires) - static_cast<std::int64_t>(rel - s.syncedReleases);
    s.syncedAcquires = acq;
    s.syncedReleases = rel;
    const std::int64_t now = syncedInUse_.fetch_add(delta, std::memory_order_relaxed) + delta;
    std::uint64_t peak = counters_.peakBlocksInUse.load(std::memory_order_relaxed);
    while (now > 0 && static_cast<std::uint64_t>(now) > peak &&
           !counters_.peakBlocksInUse.compare_exchange_weak(peak, static_cast<std::uint64_t>(now), std::memory_order_relaxed)) {
    }
}

void* SlabPool::tryAcquire() noexcept {
    // No thread cache, or late in thread teardown: straight to the shared lists, counted globally.
    if (BASE_UNLIKELY(t_cacheGone || cacheBlocks_ == 0)) {
        void* p = nullptr;
        if (refillBatch(&p, 1) == 0)
            return nullptr;
        if (verify_)
            markAllocated(p);
        retiredAcquires_.fetch_add(1, std::memory_order_relaxed);
        const std::int64_t inUse = retiredInUse_.fetch_add(1, std::memory_order_relaxed) + 1;
        std::uint64_t peak = counters_.peakBlocksInUse.load(std::memory_order_relaxed);
        while (cacheBlocks_ == 0 && inUse > 0 && static_cast<std::uint64_t>(inUse) > peak &&
               !counters_.peakBlocksInUse.compare_exchange_weak(peak, static_cast<std::uint64_t>(inUse), std::memory_order_relaxed)) {
        }
        return p;
    }
    ThreadSlot& s = bind();
    if (s.count == 0) {
        sampleInUse(s);
        s.count = static_cast<unsigned>(refillBatch(s.items, std::max<unsigned>(1, cacheBlocks_ / 2)));
        if (s.count == 0)
            return nullptr;
    }
    void* p = s.items[--s.count];
    if (verify_)
        markAllocated(p);
    s.acquires.store(s.acquires.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
#ifndef NDEBUG
    std::memset(p, 0xCD, blockBytes_);
#endif
    return p;
}

bool SlabPool::release(void* p) noexcept {
    if (verify_ && !clearAllocated(p))
        return false;
    if (scrub_)
        std::memset(p, 0, blockBytes_);
#ifndef NDEBUG
    else
        std::memset(p, 0xDD, blockBytes_);
#endif
    if (BASE_UNLIKELY(t_cacheGone || cacheBlocks_ == 0)) {
        pushToShard(&p, 1);
        retiredReleases_.fetch_add(1, std::memory_order_relaxed);
        retiredInUse_.fetch_sub(1, std::memory_order_relaxed);
        return true;
    }
    ThreadSlot& s = bind();
    s.releases.store(s.releases.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
    const unsigned cap = std::max<unsigned>(1, cacheBlocks_);
    if (s.count >= cap) {
        // Hand the newest half back to the shared free list in one locked operation.
        sampleInUse(s);
        const unsigned give = std::max<unsigned>(1, cap / 2);
        s.count -= give;
        pushToShard(s.items + s.count, give);
    }
    s.items[s.count++] = p;
    return true;
}

Stats SlabPool::stats() const noexcept {
    Stats st = counters_.snapshot();
    std::uint64_t acq = retiredAcquires_.load(std::memory_order_relaxed), rel = retiredReleases_.load(std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> g(cacheMutex());
        for (const ThreadSlot* s = slotHead_; s; s = s->next) {
            acq += s->acquires.load(std::memory_order_relaxed);
            rel += s->releases.load(std::memory_order_relaxed);
        }
    }
    st.acquires = acq;
    st.releases = rel;
    st.blocksInUse = acq >= rel ? acq - rel : 0;
    st.peakBlocksInUse = std::max(st.peakBlocksInUse, st.blocksInUse);
    const std::uint64_t leased = st.blocksInUse * blockBytes_;
    st.retainedBytes = st.mappedBytes > leased ? st.mappedBytes - leased : 0;
    return st;
}

std::size_t SlabPool::trimFree() noexcept {
    const std::size_t page = sys::pageSize();
    if (blockBytes_ < page)
        return 0;
    // The whole pages of a range go back; the count is of those.
    const auto discard = [page](void* p, std::size_t len) noexcept -> std::size_t {
        const auto at = reinterpret_cast<std::uintptr_t>(p);
        const std::uintptr_t first = (at + page - 1) & ~(page - 1);
        const std::uintptr_t last = (at + len) & ~(page - 1);
        if (last <= first)
            return 0;
        sys::vmDiscard(p, len);
        return last - first;
    };
    std::size_t offered = 0;
    for (unsigned i = 0; i < shardCount_; ++i) {
        std::lock_guard<std::mutex> g(shards_[i].mu);
        // The blocks a batch lists hold nothing; the batch's own block holds the list.
        for (auto* batch = static_cast<FreeBatch*>(shards_[i].freeHead); batch; batch = static_cast<FreeBatch*>(batch->next)) {
            for (std::size_t k = 0; k < batch->count; ++k)
                offered += discard(batch->items[k], blockBytes_);
            const std::size_t used = offsetof(FreeBatch, items) + batch->count * sizeof(void*);
            if (blockBytes_ > used)
                offered += discard(reinterpret_cast<char*>(batch) + used, blockBytes_ - used);
        }
    }
    return offered;
}

bool SlabPool::prewarm(std::size_t blocks) noexcept {
    std::size_t have = 0;
    for (unsigned i = 0; i < shardCount_; ++i) {
        std::lock_guard<std::mutex> g(shards_[i].mu);
        have += shards_[i].freeCount;
        if (shards_[i].carve)
            have += shards_[i].carve->blockCount - shards_[i].carve->carved;
        for (Slab* r = shards_[i].reserve; r; r = r->nextReserve)
            have += r->blockCount;
    }
    Shard& sh = shards_[0];
    while (have < blocks) {
        Slab* fresh = mapSlab();
        if (!fresh)
            return false;
        std::lock_guard<std::mutex> g(sh.mu);
        fresh->nextReserve = sh.reserve;
        sh.reserve = fresh;
        have += fresh->blockCount;
    }
    return true;
}

std::size_t SlabPool::takeTrimmed(void** out, std::size_t want) noexcept {
    std::unique_lock<std::mutex> g(trimmedMu_, std::try_to_lock);
    if (!g.owns_lock())
        return 0;   // a trim is under way: a fresh slab, as without one
    std::size_t n = 0;
    while (n < want) {
        Slab* sl = trimmedHead_.load(std::memory_order_relaxed);
        if (!sl)
            break;
        std::atomic<std::uint64_t>* t = sl->bits + 2 * bitmapWords_;
        unsigned char* const first = reinterpret_cast<unsigned char*>(sl) + firstBlockOffset_;
        for (std::size_t w = 0; w < bitmapWords_ && n < want && sl->trimmed; ++w) {
            std::uint64_t word = t[w].load(std::memory_order_relaxed);
            while (word && n < want) {
                const unsigned bit = base::countTrailingZeros(word);
                word &= word - 1;
                out[n++] = first + (w * 64 + bit) * blockBytes_;
                --sl->trimmed;
            }
            t[w].store(word, std::memory_order_relaxed);
        }
        if (!sl->trimmed) {
            trimmedHead_.store(sl->nextTrimmed, std::memory_order_relaxed);
            sl->nextTrimmed = nullptr;
            sl->onTrimmedList = false;
        }
    }
    return n;
}

std::size_t SlabPool::trimPages() noexcept {
    const std::size_t page = sys::pageSize();
    // At least 1 MiB back since the last trim, and at least half as many blocks as that trim left on the lists: a trim
    // walks the lists, so its cost is paid for by the frees that called for it.
    const std::uint64_t pushed = pushedSinceTrim_.load(std::memory_order_relaxed);
    if (pushed == 0 || pushed < lastStayed_.load(std::memory_order_relaxed) / 2)
        return 0;
    // Pages of blocks under two pages (trimFree does the others), once enough has come back.
    const bool byPages = blockBytes_ < 2 * page && pushed * blockBytes_ >= (std::size_t{1} << 20);
    std::unique_lock<std::mutex> one(trimMu_, std::try_to_lock);
    if (!one.owns_lock())
        return 0;
    pushedSinceTrim_.store(0, std::memory_order_relaxed);

    // Take every shard's list: its blocks are this call's until they go back.
    constexpr unsigned kMaxShards = 64;
    void* heads[kMaxShards] = {};
    const unsigned shards = std::min(shardCount_, kMaxShards);
    for (unsigned i = 0; i < shards; ++i) {
        std::lock_guard<std::mutex> g(shards_[i].mu);
        heads[i] = shards_[i].freeHead;
        shards_[i].freeHead = nullptr;
        shards_[i].freeCount = 0;
    }
    const std::size_t blocksEnd = firstBlockOffset_ + blocksPerSlab_ * blockBytes_;
    auto slabOfBlock = [&](const void* p) { return reinterpret_cast<Slab*>(reinterpret_cast<std::uintptr_t>(p) & ~(slabBytes_ - 1)); };
    auto indexOf = [&](const Slab* sl, const void* p) {
        return static_cast<std::size_t>(static_cast<const unsigned char*>(p) - reinterpret_cast<const unsigned char*>(sl) - firstBlockOffset_) / blockBytes_;
    };
    auto test = [](const std::atomic<std::uint64_t>* m, std::size_t i) { return (m[i >> 6].load(std::memory_order_relaxed) >> (i & 63)) & 1; };
    auto set = [](std::atomic<std::uint64_t>* m, std::size_t i) {
        m[i >> 6].store(m[i >> 6].load(std::memory_order_relaxed) | (std::uint64_t{1} << (i & 63)), std::memory_order_relaxed);
    };
    auto clear = [](std::atomic<std::uint64_t>* m, std::size_t i) {
        m[i >> 6].store(m[i >> 6].load(std::memory_order_relaxed) & ~(std::uint64_t{1} << (i & 63)), std::memory_order_relaxed);
    };
    // Every block of a list: a batch's items, then the batch's own block (read its `next` before it may be written).
    auto forEach = [&](void* head, auto&& fn) {
        for (auto* b = static_cast<FreeBatch*>(head); b;) {
            auto* next = static_cast<FreeBatch*>(b->next);
            const std::size_t count = b->count;
            for (std::size_t k = 0; k < count; ++k)
                fn(b->items[k]);
            fn(static_cast<void*>(b));
            b = next;
        }
    };
    // The blocks over page `from` of slab `sl`, if the page is all blocks; false when it holds the header or the tail.
    auto pageBlocks = [&](const Slab* sl, std::uintptr_t from, std::size_t* first, std::size_t* last) {
        const auto slab = reinterpret_cast<std::uintptr_t>(sl);
        if (from < slab + firstBlockOffset_ || from + page > slab + blocksEnd)
            return false;
        *first = (from - slab - firstBlockOffset_) / blockBytes_;
        *last = (from + page - 1 - slab - firstBlockOffset_) / blockBytes_;
        return true;
    };

    std::unique_lock<std::mutex> tg(trimmedMu_);
    // 0. The slabs with nothing in use leave the pool.
    Slab* seen = nullptr;
    auto see = [&](Slab* sl) {
        sl->nextSeen = seen;
        seen = sl;
    };
    for (unsigned i = 0; i < shards; ++i)
        forEach(heads[i], [&](void* p) {
            Slab* sl = slabOfBlock(p);
            if (sl->freeNow++ == 0)
                see(sl);
        });
    for (Slab* sl = trimmedHead_.load(std::memory_order_relaxed); sl; sl = sl->nextTrimmed)
        if (!sl->freeNow)
            see(sl);
    Slab* leaving = nullptr;   // (by nextSeen)
    const bool sealedNow = sealed();
    for (Slab* sl = seen; sl;) {
        Slab* const next = sl->nextSeen;
        sl->reclaim = !sealedNow && shards == shardCount_ && unused(sl);
        sl->freeNow = 0;
        if (sl->reclaim) {
            sl->nextSeen = leaving;
            leaving = sl;
        }
        sl = next;
    }
    if (leaving) {
        Slab* kept = nullptr;
        for (Slab* sl = trimmedHead_.load(std::memory_order_relaxed); sl;) {
            Slab* const next = sl->nextTrimmed;
            if (!sl->reclaim) {
                sl->nextTrimmed = kept;
                kept = sl;
            }
            sl = next;
        }
        trimmedHead_.store(kept, std::memory_order_relaxed);
    }
    if (!byPages && !leaving) {
        // The lists go back as they were: writing them anew would fault the blocks' pages in.
        std::size_t stayedAll = 0;
        for (unsigned i = 0; i < shards; ++i) {
            auto* tail = static_cast<FreeBatch*>(heads[i]);
            if (!tail)
                continue;
            std::size_t n = 0;
            for (;; tail = static_cast<FreeBatch*>(tail->next)) {
                n += tail->count + 1;
                if (!tail->next)
                    break;
            }
            stayedAll += n;
            std::lock_guard<std::mutex> g(shards_[i].mu);
            tail->next = shards_[i].freeHead;
            shards_[i].freeHead = heads[i];
            shards_[i].freeCount += n;
        }
        lastStayed_.store(stayedAll, std::memory_order_relaxed);
        return 0;
    }
    // 1. Mark every listed block (holders too: their lists are read before anything is written).
    if (byPages)
        for (unsigned i = 0; i < shards; ++i)
            forEach(heads[i], [&](void* p) {
                Slab* sl = slabOfBlock(p);
                if (!sl->reclaim)
                    set(sl->bits + bitmapWords_, indexOf(sl, p));
            });
    // 2. A block over a page whose every block is free (listed now, or trimmed before) is trimmed: it leaves the lists.
    auto pageFree = [&](const Slab* sl, std::uintptr_t from) {
        std::size_t first, last;
        if (!pageBlocks(sl, from, &first, &last))
            return false;
        for (std::size_t j = first; j <= last; ++j)
            if (!test(sl->bits + bitmapWords_, j) && !test(sl->bits + 2 * bitmapWords_, j))
                return false;
        return true;
    };
    auto trims = [&](const Slab* sl, const void* p) {
        const auto at = reinterpret_cast<std::uintptr_t>(p);
        for (std::uintptr_t from = at & ~(page - 1); from < at + blockBytes_; from += page)
            if (pageFree(sl, from))
                return true;
        return false;
    };
    // 3. Each shard's list is made again of the blocks that stay; the others are recorded as trimmed. A new batch's block
    //    is one that stays, and every block is visited after the batch that listed it (or as that batch's own block,
    //    after its items), so nothing is written over that is still to be read. Marks of the blocks that stay go.
    Slab* touched = nullptr;   // slabs with blocks trimmed now (nextTouched)
    const std::size_t room = batchRoom();
    std::size_t stayed[kMaxShards] = {};
    void* rebuilt[kMaxShards] = {};
    for (unsigned i = 0; i < shards; ++i) {
        FreeBatch* cur = nullptr;
        forEach(heads[i], [&](void* p) {
            Slab* sl = slabOfBlock(p);
            if (sl->reclaim)
                return;
            const std::size_t idx = indexOf(sl, p);
            if (byPages && trims(sl, p)) {
                set(sl->bits + 2 * bitmapWords_, idx);   // (its mark stays: step 4 looks for it)
                ++sl->trimmed;
                if (!sl->touched) {
                    sl->touched = true;
                    sl->nextTouched = touched;
                    touched = sl;
                }
                return;
            }
            clear(sl->bits + bitmapWords_, idx);
            ++stayed[i];
            if (cur && cur->count < room) {
                cur->items[cur->count++] = p;
                return;
            }
            auto* b = static_cast<FreeBatch*>(p);
            b->next = cur;
            b->count = 0;
            cur = b;
        });
        rebuilt[i] = cur;
    }
    // (The chain built above runs from the newest batch back; order does not matter to the lists.)
    for (unsigned i = 0; i < shards; ++i) {
        if (!rebuilt[i])
            continue;
        auto* tail = static_cast<FreeBatch*>(rebuilt[i]);
        while (tail->next)
            tail = static_cast<FreeBatch*>(tail->next);
        std::lock_guard<std::mutex> g(shards_[i].mu);
        tail->next = shards_[i].freeHead;
        shards_[i].freeHead = rebuilt[i];
        shards_[i].freeCount += stayed[i];
    }
    std::size_t stayedAll = 0;
    for (unsigned i = 0; i < shards; ++i)
        stayedAll += stayed[i];
    lastStayed_.store(stayedAll, std::memory_order_relaxed);
    // 4. The pages of the blocks trimmed now go back (once each: their marks are cleared as they go), and those slabs
    //    join the list `takeTrimmed` serves from.
    std::size_t given = 0;
    while (touched) {
        Slab* sl = touched;
        touched = sl->nextTouched;
        sl->nextTouched = nullptr;
        sl->touched = false;
        const auto slab = reinterpret_cast<std::uintptr_t>(sl);
        std::uintptr_t runFrom = 0, runTo = 0;
        for (std::uintptr_t from = (slab + firstBlockOffset_ + page - 1) & ~(page - 1); from + page <= slab + blocksEnd; from += page) {
            std::size_t first, last;
            bool fresh = false, all = pageBlocks(sl, from, &first, &last);
            for (std::size_t j = first; all && j <= last; ++j) {
                all = test(sl->bits + 2 * bitmapWords_, j);
                fresh = fresh || test(sl->bits + bitmapWords_, j);
            }
            if (all && fresh) {
                if (runTo != from) {
                    if (runTo > runFrom)
                        sys::vmDiscard(reinterpret_cast<void*>(runFrom), runTo - runFrom);
                    runFrom = from;
                }
                runTo = from + page;
                given += page;
            }
        }
        if (runTo > runFrom)
            sys::vmDiscard(reinterpret_cast<void*>(runFrom), runTo - runFrom);
        for (std::size_t w = 0; w < bitmapWords_; ++w)
            sl->bits[bitmapWords_ + w].store(0, std::memory_order_relaxed);
        if (!sl->onTrimmedList) {
            sl->onTrimmedList = true;
            sl->nextTrimmed = trimmedHead_.load(std::memory_order_relaxed);
            trimmedHead_.store(sl, std::memory_order_relaxed);
        }
    }
    tg.unlock();
    // 5. The slabs that leave. Nothing points into them any more.
    while (leaving) {
        Slab* const sl = leaving;
        leaving = sl->nextSeen;
        {
            std::lock_guard<std::mutex> grow(growMu_);
            registryErase(sl);
            slabs_.fetch_sub(1, std::memory_order_relaxed);
            counters_.unmapCalls.fetch_add(1, std::memory_order_relaxed);
            counters_.mappedBytes.fetch_sub(slabBytes_, std::memory_order_relaxed);
            mapped_->fetch_sub(slabBytes_, std::memory_order_relaxed);
        }
        if (source_)
            source_->give(sl);
        else
            sys::vmUnmap(sl, slabBytes_);
        given += slabBytes_;
    }
    return given;
}

}  // namespace mem
