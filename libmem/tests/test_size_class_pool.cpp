// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include <atomic>
#include <cstring>
#include <thread>
#include <vector>
#if !defined(_WIN32)
#include <sys/mman.h>
#endif

#include "bench/alloc_budget.hpp"
#include "mem/size_class_pool.hpp"
#include "mini_test.hpp"
#include "sys/proc.hpp"
#include "sys/vm.hpp"

using namespace std::chrono_literals;
using mem::PoolOptions;
using mem::SizeClassPool;

namespace {
std::atomic<int> g_misuse{0};
void countMisuse(void*, const char*) { ++g_misuse; }

PoolOptions opts() {
    PoolOptions o;
    o.classes = mem::ClassTable::pow2(256, 8u << 20);
    o.smallLimit = 16 << 10;
    o.slabBytes = 256 << 10;
    o.shards = 4;
    o.retainLargeBytes = 16 << 20;
    o.releaseIdleAfter = 20ms;
    o.hooks.onMisuse = countMisuse;
    o.hooks.abortOnMisuse = false;
    return o;
}
}  // namespace

TEST(capacitiesAndAlignment) {
    SizeClassPool pool(opts());
    for (std::size_t n : {1u, 200u, 256u, 257u, 5000u, 16384u, 16385u, 100000u, 1u << 20, 8u << 20}) {
        auto b = pool.acquire(n);
        CHECK(b.data != nullptr);
        CHECK(b.capacity >= n);
        CHECK(b.capacity < 2 * std::max<std::size_t>(n, 256));
        CHECK_EQ(reinterpret_cast<std::uintptr_t>(b.data) % 64, 0u);
        if (b.capacity > (16 << 10))
            CHECK_EQ(reinterpret_cast<std::uintptr_t>(b.data) % 4096, 0u);   // large blocks are page aligned
        std::memset(b.data, 0x11, b.capacity);   // the whole capacity is writable
        pool.release(b);
    }
    CHECK_EQ(pool.stats().blocksInUse, 0u);
    CHECK(!pool.tryAcquire((8u << 20) + 1).data);
    bool threw = false;
    try { pool.acquire((8u << 20) + 1); } catch (const std::bad_alloc&) { threw = true; }
    CHECK(threw);
}

TEST(classesUnderSixtyFourBytes) {
    mem::PoolOptions o = opts();
    o.classes = mem::ClassTable::quarterSteps(16, 8u << 20);
    SizeClassPool pool(o);
    std::vector<SizeClassPool::Block> held;
    for (std::size_t n : {1u, 16u, 17u, 32u, 33u, 48u, 49u, 64u, 65u, 129u, 193u, 257u}) {
        for (int i = 0; i < 300; ++i) {
            auto b = pool.acquire(n);
            CHECK(b.capacity >= n);
            CHECK_EQ(b.capacity, n <= 64 ? (n + 15) / 16 * 16 : n <= 256 ? (n + 63) / 64 * 64 : std::size_t{320});
            CHECK_EQ(reinterpret_cast<std::uintptr_t>(b.data) % (b.capacity < 64 ? 16 : 64), 0u);
            std::memset(b.data, int(n), b.capacity);
            held.push_back(b);
        }
    }
    for (const auto& b : held) {
        CHECK_EQ(static_cast<unsigned char*>(b.data)[b.capacity - 1], static_cast<unsigned char*>(b.data)[0]);   // no neighbour wrote here
        pool.release(b);
    }
    CHECK_EQ(pool.stats().blocksInUse, 0u);
}

TEST(largeBlocksAreReusedNotRemapped) {
    SizeClassPool pool(opts());
    auto a = pool.acquire(1 << 20);
    void* addr = a.data;
    pool.release(a);
    const auto maps = pool.stats().mapCalls;
    auto b = pool.acquire(900 << 10);
    CHECK(b.data == addr);
    CHECK_EQ(pool.stats().mapCalls, maps);
    pool.release(b);
}

TEST(largeBlocksResizeWithoutACopy) {
    g_misuse = 0;
    SizeClassPool pool(opts());
    // The same class: the same block.
    auto a = pool.acquire(600 << 10);
    auto same = pool.tryResize(a, 700 << 10);
    CHECK(same.data == a.data && same.capacity == a.capacity);
    // Grown across classes, again and again: the bytes come along.
    auto* p = static_cast<unsigned char*>(a.data);
    for (std::size_t i = 0; i < (600u << 10); ++i)
        p[i] = static_cast<unsigned char>(i * 7);
    SizeClassPool::Block b = a;
#if defined(_WIN32)   // (a block does not grow there: a larger one, for the shrink below)
    CHECK(pool.tryResize(a, 2u << 20).data == nullptr);
    b = pool.acquire(8u << 20);
    std::memcpy(b.data, a.data, 600u << 10);
    pool.release(a);
#else
    for (std::size_t want = 2u << 20; want <= (8u << 20); want *= 2) {
        // Something mapped right after the block, so that the pages must move now and then.
        auto blocker = pool.acquire(64 << 10);
        const SizeClassPool::Block grown = pool.tryResize(b, want);
        CHECK(grown.data != nullptr);
        CHECK(grown.capacity >= want);
        b = grown;
        pool.release(blocker);
    }
#endif
    p = static_cast<unsigned char*>(b.data);
    bool kept = true;
    for (std::size_t i = 0; i < (600u << 10); ++i)
        kept = kept && p[i] == static_cast<unsigned char>(i * 7);
    CHECK(kept);
    std::memset(b.data, 1, b.capacity);   // every page of it is the caller's
    // Shrunk: in place, and what is left is kept.
    const SizeClassPool::Block small = pool.tryResize(b, 1 << 20);
    CHECK(small.data == b.data);
    CHECK_EQ(small.capacity, std::size_t(1) << 20);
    CHECK_EQ(static_cast<unsigned char*>(small.data)[(1 << 20) - 1], 1);
    pool.release(small);
    // A small class is not resized this way; the block stays the caller's.
    auto c = pool.acquire(1024);
    CHECK(pool.tryResize(c, 64 << 10).data == nullptr);
    pool.release(c);
    CHECK_EQ(g_misuse.load(), 0);
}

#if !defined(_WIN32)
TEST(aLargeBlockMovesWhenThePagesAfterItAreTaken) {
    g_misuse = 0;
    SizeClassPool pool(opts());
    auto a = pool.acquire(600 << 10);
    auto* p = static_cast<unsigned char*>(a.data);
    for (std::size_t i = 0; i < a.capacity; ++i)
        p[i] = static_cast<unsigned char>(i * 13);
    // A page mapped right after the block (or elsewhere, when something is there already): it cannot grow where it is,
    // so its pages move.
    char* const after = static_cast<char*>(a.data) + sys::roundUpToPage(a.capacity);
    void* page = ::mmap(after, sys::pageSize(), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(page != MAP_FAILED);
    const SizeClassPool::Block grown = pool.tryResize(a, 2u << 20);
    CHECK(grown.data != nullptr && grown.data != a.data);
    CHECK(grown.capacity >= (2u << 20));
    p = static_cast<unsigned char*>(grown.data);
    bool kept = true;
    for (std::size_t i = 0; i < a.capacity; ++i)
        kept = kept && p[i] == static_cast<unsigned char>(i * 13);
    CHECK(kept);
    std::memset(grown.data, 1, grown.capacity);   // every page of it is the caller's
    pool.release(grown);
    ::munmap(page, sys::pageSize());
    CHECK_EQ(g_misuse.load(), 0);
}
#endif

TEST(retentionCapUnmapsTheExcess) {
    PoolOptions o = opts();
    o.retainLargeBytes = 4 << 20;
    SizeClassPool pool(o);
    std::vector<SizeClassPool::Block> blocks;
    for (int i = 0; i < 8; ++i)
        blocks.push_back(pool.acquire(2 << 20));
    for (auto& b : blocks)
        pool.release(b);
    const auto s = pool.stats();
    CHECK(s.retainedBytes <= (4u << 20));
    CHECK(s.unmapCalls >= 6u);
    CHECK(s.mappedBytes <= (4u << 20) + 4096);
}

TEST(blockAboveTheRetainLimitIsUnmappedAtOnce) {
    PoolOptions o = opts();
    o.classes = mem::ClassTable::pow2(256, 32u << 20);
    o.retainLargeBytes = 64 << 20;
    o.retainBlockMaxBytes = 4 << 20;
    SizeClassPool pool(o);
    // A block within the limit stays mapped for the next acquire; a larger one goes back to the OS when released.
    auto small = pool.acquire(2 << 20);
    pool.release(small);
    CHECK_EQ(pool.stats().unmapCalls, 0u);
    CHECK(pool.idleLargeBytes() >= (2u << 20));
    auto big = pool.acquire(16 << 20);
    std::memset(big.data, 1, big.capacity);
    const auto mapped = pool.stats().mappedBytes;
    pool.release(big);
    const auto s = pool.stats();
    CHECK_EQ(s.unmapCalls, 1u);
    CHECK(s.mappedBytes + (16u << 20) <= mapped);
    CHECK(pool.idleLargeBytes() < (4u << 20) + (1u << 20));
    CHECK_EQ(s.blocksInUse, 0u);
}

TEST(hugePageAdviceForLargeBlocks) {
    PoolOptions o = opts();
    o.classes = mem::ClassTable::pow2(256, 32u << 20);
    o.hugeLargeBytes = 2 << 20;
    SizeClassPool pool(o);
    // The advice changes no behavior: a block at or above the size is written through, released and acquired again.
    for (const std::size_t bytes : {std::size_t(1) << 20, std::size_t(2) << 20, std::size_t(9) << 20}) {
        auto b = pool.acquire(bytes);
        CHECK(b.data != nullptr);
        CHECK(b.capacity >= bytes);
        std::memset(b.data, 0x5A, b.capacity);
        CHECK_EQ(static_cast<unsigned char*>(b.data)[b.capacity - 1], 0x5Au);
        pool.release(b);
        auto again = pool.acquire(bytes);
        std::memset(again.data, 0x33, again.capacity);
        pool.release(again);
    }
    CHECK_EQ(pool.stats().blocksInUse, 0u);
    CHECK_EQ(pool.stats().misuse, 0u);
}

TEST(idleLargeBlocksGivePagesBackButKeepTheMapping) {
    SizeClassPool pool(opts());
    auto b = pool.acquire(8 << 20);
    std::memset(b.data, 1, b.capacity);
    void* addr = b.data;
    const std::size_t resident = sys::residentBytes();
    pool.release(b);
    std::this_thread::sleep_for(60ms);
    pool.trim();
    CHECK(sys::residentBytes() + (6u << 20) < resident);
    auto again = pool.acquire(8 << 20);
    CHECK(again.data == addr);                               // same mapping
#if !defined(_WIN32) && !defined(__APPLE__)
    CHECK_EQ(static_cast<unsigned char*>(again.data)[4096], 0);   // and it reads as zero again (Windows, macOS: unspecified)
#endif
    pool.release(again);
}

TEST(misuseIsReportedNotFatal) {
    SizeClassPool pool(opts());
    g_misuse = 0;
    auto small = pool.acquire(300);
    auto big = pool.acquire(1 << 20);
    pool.release(small);
    pool.release(small);                                      // double free (slab)
    pool.release(big);
    pool.release(big);                                        // double free (large)
    pool.release({big.data, big.capacity / 2});               // wrong capacity for a large block
    int local;
    pool.release({&local, 512});                              // foreign pointer
    pool.release({&local, 12345});                            // capacity not a class
    CHECK_EQ(g_misuse.load(), 5);
    CHECK_EQ(pool.stats().misuse, 5u);
    CHECK_EQ(pool.stats().blocksInUse, 0u);
}

TEST(sealBorrowsFromLargerClassesOrRefuses) {
    PoolOptions o = opts();
    o.borrowClasses = 2;
    SizeClassPool pool(o);
    pool.prewarm(pool.classes().classOf(1024), 1);            // one 1 KiB... slab holds many
    pool.prewarm(pool.classes().classOf(4096), 4);
    pool.seal();
    // 4096-class blocks already exist inside a mapped slab; 2048 asks borrow from it when 2048 runs dry.
    std::vector<SizeClassPool::Block> got;
    for (int i = 0; i < 100000; ++i) {
        auto b = pool.tryAcquire(2048);
        if (!b.data)
            break;
        got.push_back(b);
    }
    CHECK(pool.stats().borrowed > 0u);
    CHECK(pool.stats().refused > 0u);
    for (auto& b : got)
        pool.release(b);                                      // borrowed blocks go home to their own class
    CHECK_EQ(pool.stats().blocksInUse, 0u);
    CHECK(!pool.tryAcquire(1 << 20).data);                    // sealed: no new large mapping either
}

TEST(quotaStopsGrowth) {
    PoolOptions o = opts();
    o.maxBytes = 3 << 20;
    SizeClassPool pool(o);
    std::vector<SizeClassPool::Block> held;
    while (auto b = pool.tryAcquire(1 << 20))
        held.push_back(b);
    CHECK_EQ(held.size(), 3u);
    for (auto& b : held)
        pool.release(b);
}

TEST(bufferLeaseReturnsItself) {
    SizeClassPool pool(opts());
    {
        mem::Buffer a(pool, 5000);
        mem::Buffer b(std::move(a));
        CHECK(!a);
        CHECK(b.capacity() >= 5000);
        CHECK_EQ(pool.stats().blocksInUse, 1u);
    }
    CHECK_EQ(pool.stats().blocksInUse, 0u);
}

TEST(statsFormatters) {
    SizeClassPool pool(opts());
    auto b = pool.acquire(100);
    char buf[1024];
    const std::size_t n = pool.stats().toJson(buf, sizeof buf);
    CHECK(n < sizeof buf);
    CHECK(std::strstr(buf, "\"blocksInUse\":1") != nullptr);
    const std::size_t m = pool.stats().toPrometheus(buf, sizeof buf, "x_");
    CHECK(m < sizeof buf);
    CHECK(std::strstr(buf, "x_blocks_in_use 1") != nullptr);
    CHECK(pool.stats().toJson(nullptr, 0) == n);              // size query
    pool.release(b);
}

TEST(randomSizesFromManyThreadsKeepInvariants) {
    PoolOptions o = opts();
    SizeClassPool pool(o);
    constexpr int kThreads = 8;
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
        threads.emplace_back([&, t] {
            std::vector<std::pair<SizeClassPool::Block, unsigned char>> held;
            std::uint64_t rng = 0x2545F4914F6CDD1Dull * (t + 1);
            while (std::chrono::steady_clock::now() < deadline) {
                for (int i = 0; i < 200; ++i) {
                    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                    if (held.size() < 32 && (rng & 3) != 0) {
                        const std::size_t size = 1 + (rng >> 8) % (rng & 64 ? 40000 : 3000000);
                        auto b = pool.tryAcquire(size);
                        if (!b.data) { ++failures; continue; }
                        const unsigned char tag = static_cast<unsigned char>(t * 16 + 1);
                        std::memset(b.data, tag, std::min<std::size_t>(b.capacity, 4096));
                        held.push_back({b, tag});
                    } else if (!held.empty()) {
                        const std::size_t k = rng % held.size();
                        auto [b, tag] = held[k];
                        for (std::size_t x = 0; x < std::min<std::size_t>(b.capacity, 4096); x += 61)
                            if (static_cast<unsigned char*>(b.data)[x] != tag) { ++failures; break; }
                        held[k] = held.back();
                        held.pop_back();
                        pool.release(b);
                    }
                }
            }
            for (auto& [b, tag] : held) pool.release(b);
        });
    for (auto& th : threads) th.join();
    CHECK_EQ(failures.load(), 0);
    const auto s = pool.stats();
    CHECK_EQ(s.blocksInUse, 0u);
    CHECK_EQ(s.misuse, 0u);
    CHECK(s.mappedBytes <= (1u << 30));
}

TEST(steadyStateAllocatesNothingAndMapsNothing) {
    SizeClassPool pool(opts());
    for (std::size_t n : {300u, 4000u, 70000u, 3000000u})
        pool.prewarm(pool.classes().classOf(n), 8);
    const auto before = pool.stats();
    {
        tst::AllocScope scope;
        for (int i = 0; i < 200000; ++i)
            for (std::size_t n : {300u, 4000u, 70000u, 3000000u}) {
                auto b = pool.acquire(n);
                static_cast<char*>(b.data)[0] = 1;
                pool.release(b);
            }
        CHECK_EQ(scope.calls(), 0ull);
    }
    const auto after = pool.stats();
    CHECK_EQ(after.mapCalls, before.mapCalls);
    CHECK_EQ(after.unmapCalls, before.unmapCalls);
}

TEST(largeBlocksReleasedOnOtherThreadsGoHome) {
    // Producers map large blocks into their home stripes; consumers release them from other threads. Each block is
    // tagged so a block handed to two owners at once would be caught.
    g_misuse = 0;
    PoolOptions o = opts();
    o.shards = 8;
    o.maxIdlePerLargeClass = 6;
    SizeClassPool pool(o);
    constexpr int kPairs = 3, kItems = 20000, kRing = 64;
    struct Ring {
        std::atomic<std::uint64_t> head{0}, tail{0};
        SizeClassPool::Block slots[kRing];
    };
    std::vector<Ring> rings(kPairs);
    std::atomic<int> bad{0};
    std::vector<std::thread> ts;
    for (int p = 0; p < kPairs; ++p) {
        ts.emplace_back([&, p] {
            Ring& r = rings[p];
            for (int i = 0; i < kItems; ++i) {
                const std::size_t want = (32u << 10) + static_cast<std::size_t>((i * 7919 + p) % (400 << 10));
                SizeClassPool::Block b = pool.acquire(want);
                std::memset(b.data, p + 1, 64);
                while (r.head.load(std::memory_order_acquire) - r.tail.load(std::memory_order_acquire) == kRing)
                    std::this_thread::yield();
                r.slots[r.head.load(std::memory_order_relaxed) % kRing] = b;
                r.head.fetch_add(1, std::memory_order_release);
            }
        });
        ts.emplace_back([&, p] {
            Ring& r = rings[p];
            for (int i = 0; i < kItems; ++i) {
                while (r.tail.load(std::memory_order_acquire) == r.head.load(std::memory_order_acquire))
                    std::this_thread::yield();
                SizeClassPool::Block b = r.slots[r.tail.load(std::memory_order_relaxed) % kRing];
                r.tail.fetch_add(1, std::memory_order_release);
                const auto* bytes = static_cast<const unsigned char*>(b.data);
                for (int k = 0; k < 64; ++k)
                    if (bytes[k] != p + 1)
                        ++bad;
                pool.release(b);
            }
        });
    }
    for (auto& t : ts)
        t.join();
    CHECK_EQ(bad.load(), 0);
    CHECK_EQ(g_misuse.load(), 0);
    const auto st = pool.stats();
    CHECK_EQ(st.blocksInUse, 0u);
    CHECK_EQ(st.acquires, st.releases);
    CHECK(pool.idleLargeBytes() <= o.retainLargeBytes);
    pool.releaseIdleLarge();
    CHECK_EQ(pool.idleLargeBytes(), 0u);
}

TEST(largeBlockOfAnotherPoolIsMisuse) {
    g_misuse = 0;
    SizeClassPool a(opts()), b(opts());
    SizeClassPool::Block x = a.acquire(1 << 20);
    b.release(x);                       // b never mapped it
    CHECK_EQ(g_misuse.load(), 1);
    a.release(x);
    CHECK_EQ(g_misuse.load(), 1);
    a.release(x);                       // double free
    CHECK_EQ(g_misuse.load(), 2);
}

int main() { return tst::runAll("size_class_pool"); }

// Classes outside the thread cache's sizes use the shared lists, and a flush gives a thread's cached blocks back.
TEST(threadCacheSizesAndFlush) {
    mem::PoolOptions o;
    o.threadCacheBlocks = 8;
    o.threadCacheMinBytes = 512;
    o.threadCacheMaxBytes = 4096;
    o.shards = 1;
    mem::SizeClassPool pool(o);
    for (const std::size_t bytes : {std::size_t{256}, std::size_t{1024}, std::size_t{8192}}) {
        void* first = pool.acquire(bytes).data;
        pool.release({first, bytes});
        mem::SlabPool::flushAllThisThread();
        const auto again = pool.acquire(bytes);
        CHECK(again.data != nullptr);
        pool.release(again);
    }
    mem::SlabPool::flushAllThisThread();
    CHECK_EQ(pool.stats().blocksInUse, std::uint64_t{0});
}
