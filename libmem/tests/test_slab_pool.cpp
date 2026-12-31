// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "mem/size_class_pool.hpp"
#include <atomic>
#include <cstring>
#include <memory>
#include <set>
#include <thread>
#include <vector>

#include "base/status.hpp"
#include "bench/alloc_budget.hpp"
#include "mem/slab_pool.hpp"
#include "mini_test.hpp"
#include "sys/vm.hpp"

using mem::SlabPool;
using mem::SlabPoolOptions;

namespace {
std::atomic<int> g_misuse{0};
void countMisuse(void*, const char*) { ++g_misuse; }

SlabPoolOptions opts(std::size_t block = 256) {
    SlabPoolOptions o;
    o.blockBytes = block;
    o.slabBytes = 64 << 10;
    o.shards = 4;
    o.maxSlabs = 64;
    o.hooks.onMisuse = countMisuse;
    o.hooks.abortOnMisuse = false;
    return o;
}
}  // namespace

TEST(blocksAreAlignedDistinctAndReusable) {
    SlabPool pool(opts());
    std::set<void*> seen;
    std::vector<void*> blocks;
    for (int i = 0; i < 1000; ++i) {
        void* p = pool.tryAcquire();
        CHECK(p != nullptr);
        CHECK_EQ(reinterpret_cast<std::uintptr_t>(p) % 64, 0u);
        CHECK(seen.insert(p).second);
        std::memset(p, 0xAB, 256);
        blocks.push_back(p);
    }
    CHECK_EQ(pool.stats().blocksInUse, 1000u);
    for (void* p : blocks)
        CHECK(pool.release(p));
    CHECK_EQ(pool.stats().blocksInUse, 0u);
    const auto mapsBefore = pool.stats().mapCalls;
    for (int i = 0; i < 1000; ++i)
        CHECK(pool.tryAcquire() != nullptr);   // all served from the free lists
    CHECK_EQ(pool.stats().mapCalls, mapsBefore);
}

TEST(freeBlocksOfAPageGiveEveryPageBack) {
    SlabPoolOptions o;
    o.blockBytes = sys::pageSize();
    o.slabBytes = 128 * sys::pageSize();
    o.threadCacheBlocks = 0;
    SlabPool pool(o);
    std::vector<void*> blocks;
    for (int i = 0; i < 64; ++i) {
        blocks.push_back(pool.tryAcquire());
        CHECK(blocks.back() != nullptr);
        CHECK_EQ(reinterpret_cast<std::uintptr_t>(blocks.back()) % sys::pageSize(), 0u);
    }
    for (void* p : blocks)
        CHECK(pool.release(p));
    CHECK_EQ(pool.stats().blocksInUse, 0u);
    CHECK(pool.trimFree() >= 63 * sys::pageSize());
}

TEST(blocksUnderSixtyFourBytes) {
    for (const std::size_t block : {std::size_t{16}, std::size_t{32}, std::size_t{48}}) {
        SlabPool pool(opts(block));
        g_misuse = 0;
        std::set<void*> seen;
        std::vector<void*> blocks;
        for (int i = 0; i < 5000; ++i) {
            void* p = pool.tryAcquire();
            CHECK(p != nullptr);
            CHECK_EQ(reinterpret_cast<std::uintptr_t>(p) % 16, 0u);
            CHECK(seen.insert(p).second);
            std::memset(p, 0xAB, block);
            blocks.push_back(p);
        }
        // Next to each other: a block takes its own size of the slab.
        CHECK(pool.stats().mappedBytes <= ((5000 * block + (64u << 10)) / (64u << 10) + 1) * (64u << 10));
        for (void* p : blocks)
            CHECK(pool.release(p));
        CHECK(!pool.release(blocks[0]));   // double free
        CHECK_EQ(g_misuse.load(), 1);
        const auto mapsBefore = pool.stats().mapCalls;
        seen.clear();
        for (int i = 0; i < 5000; ++i)
            CHECK(seen.insert(pool.tryAcquire()).second);   // all from the free lists, each once
        CHECK_EQ(pool.stats().mapCalls, mapsBefore);
    }
    bool threw = false;
    try { SlabPool pool(opts(24)); } catch (const base::Error&) { threw = true; }
    CHECK(threw);
}

TEST(poolsOfManySizesTakeSlabsFromOneSource) {
    mem::SlabSource source(64 << 10);
    // The registries of the pools in memory of the caller's, as a parent of many pools gives them.
    std::vector<std::atomic<std::uintptr_t>> registries(3 * SlabPool::registryEntries(64));
    {
        std::vector<std::unique_ptr<SlabPool>> pools;
        std::size_t at = 0;
        for (const std::size_t block : {std::size_t{16}, std::size_t{256}, std::size_t{4096}}) {
            SlabPoolOptions o = opts(block);
            o.source = &source;
            o.registry = registries.data() + at++ * SlabPool::registryEntries(64);
            pools.push_back(std::make_unique<SlabPool>(o));
        }
        std::set<std::uintptr_t> slabs;
        std::vector<std::pair<SlabPool*, void*>> held;
        for (int round = 0; round < 40; ++round)
            for (auto& pool : pools) {
                void* p = pool->tryAcquire();
                CHECK(p != nullptr);
                CHECK(pool->owns(p));
                std::memset(p, 0x5a, pool->blockBytes());
                slabs.insert(reinterpret_cast<std::uintptr_t>(p) & ~std::uintptr_t{(64 << 10) - 1});
                held.emplace_back(pool.get(), p);
            }
        CHECK(slabs.size() >= 5);   // 40 blocks of 4096 bytes are three slabs; the other pools one each
        for (auto& [pool, p] : held) {
            for (auto& other : pools)
                CHECK_EQ(other->owns(p), other.get() == pool);
            CHECK(pool->release(p));
        }
        SlabPoolOptions large = opts(8192);
        large.slabBytes = 256 << 10;   // not the source's size: this pool maps its own slabs
        large.source = &source;
        SlabPool own(large);
        void* p = own.tryAcquire();
        CHECK(p != nullptr);
        CHECK(own.release(p));
    }
    // The pools are gone with their slabs; the source still gives slabs, and lets go of the rest when it ends.
    void* slab = source.take();
    CHECK(slab != nullptr);
    CHECK_EQ(reinterpret_cast<std::uintptr_t>(slab) % (64 << 10), 0u);
    std::memset(slab, 1, 64 << 10);
    sys::vmUnmap(slab, 64 << 10);
}

TEST(misuseIsDetectedAndContained) {
    SlabPool pool(opts());
    g_misuse = 0;
    void* p = pool.tryAcquire();
    CHECK(pool.release(p));
    CHECK(!pool.release(p));                                  // double free
    CHECK_EQ(g_misuse.load(), 1);
    int onStack = 0;
    CHECK(!pool.release(&onStack));                           // foreign pointer
    CHECK(!pool.release(nullptr));                            // null is foreign too
    void* q = pool.tryAcquire();
    CHECK(!pool.release(static_cast<char*>(q) + 8));          // inside a block
    CHECK_EQ(g_misuse.load(), 4);
    CHECK(pool.release(q));
    // The free list is intact: a double free did not push the block twice.
    void* a = pool.tryAcquire();
    void* b = pool.tryAcquire();
    CHECK(a != b);
    CHECK_EQ(pool.stats().misuse, 4u);
}

TEST(quotaAndSeal) {
    SlabPoolOptions o = opts();
    o.maxBytes = 2 * o.slabBytes;
    SlabPool pool(o);
    std::vector<void*> blocks;
    while (void* p = pool.tryAcquire())
        blocks.push_back(p);
    CHECK(blocks.size() > pool.blocksPerSlab());
    CHECK(blocks.size() <= 2 * pool.blocksPerSlab());
    CHECK(pool.stats().refused >= 1u);
    for (void* p : blocks)
        pool.release(p);

    SlabPool sealed(opts());
    CHECK(sealed.prewarm(100));
    sealed.seal();
    const auto maps = sealed.stats().mapCalls;
    std::vector<void*> got;
    for (std::size_t i = 0; i < sealed.blocksPerSlab() * 2; ++i)
        if (void* p = sealed.tryAcquire())
            got.push_back(p);
    CHECK_EQ(sealed.stats().mapCalls, maps);                  // no new slab after seal
    CHECK(got.size() >= 100 && got.size() <= sealed.blocksPerSlab() * 2);
}

TEST(manyThreadsNeverShareABlock) {
    SlabPool pool(opts(128));
    constexpr int kThreads = 8, kRounds = 200000;
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
        threads.emplace_back([&, t] {
            std::vector<unsigned char*> held;
            std::uint64_t rng = 0x9E3779B97F4A7C15ull * (t + 1);
            for (int i = 0; i < kRounds; ++i) {
                rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                if (held.size() < 64 && (rng & 3) != 0) {
                    auto* p = static_cast<unsigned char*>(pool.tryAcquire());
                    if (!p) { ++failures; continue; }
                    std::memset(p, t + 1, 128);
                    held.push_back(p);
                } else if (!held.empty()) {
                    const std::size_t k = rng % held.size();
                    unsigned char* p = held[k];
                    for (int b = 0; b < 128; ++b)
                        if (p[b] != t + 1) { ++failures; break; }   // someone else wrote into our block
                    held[k] = held.back();
                    held.pop_back();
                    if (!pool.release(p)) ++failures;
                }
            }
            for (auto* p : held) pool.release(p);
        });
    for (auto& th : threads) th.join();
    CHECK_EQ(failures.load(), 0);
    CHECK_EQ(pool.stats().blocksInUse, 0u);
    CHECK_EQ(pool.stats().misuse, 0u);
    // The pool needed only what the peak required.
    CHECK(pool.slabCount() * pool.blocksPerSlab() <= (kThreads * 64 + pool.blocksPerSlab() * 2 * 4));
}

TEST(steadyStateAllocatesNothing) {
    SlabPool pool(opts());
    CHECK(pool.prewarm(512));
    std::vector<void*> held;
    held.reserve(64);
    {
        tst::AllocScope scope;
        for (int i = 0; i < 1000000; ++i) {
            held.push_back(pool.tryAcquire());
            if (held.size() == 64) {
                for (void* p : held) pool.release(p);
                held.clear();
            }
        }
        for (void* p : held) pool.release(p);
        CHECK_EQ(scope.calls(), 0ull);
    }
    CHECK_EQ(pool.stats().blocksInUse, 0u);
}

TEST(threadExitReturnsCachedBlocksToThePool) {
    SlabPool pool(opts());
    std::thread([&] {
        std::vector<void*> v;
        for (int i = 0; i < 5; ++i) v.push_back(pool.tryAcquire());
        for (void* p : v) pool.release(p);   // all end up in this thread's cache
    }).join();
    CHECK_EQ(pool.stats().blocksInUse, 0u);
    CHECK_EQ(pool.stats().acquires, 5u);
    const auto maps = pool.stats().mapCalls;
    std::thread([&] {
        for (int i = 0; i < 5; ++i) CHECK(pool.tryAcquire() != nullptr);
    }).join();
    CHECK_EQ(pool.stats().mapCalls, maps);   // the blocks came back through the shared free list, no new slab
}

TEST(poolsComeAndGoWhileThreadsKeepStaleCaches) {
    // Same thread, many short-lived pools: each pool's slot in the thread cache is taken over by the next one.
    for (int i = 0; i < 300; ++i) {
        SlabPool pool(opts());
        void* a = pool.tryAcquire();
        void* b = pool.tryAcquire();
        pool.release(a);
        (void)b;   // deliberately leaked into the destroyed pool
    }
    // A long-lived worker keeps its slot (and one cached block) for a pool that is destroyed under it.
    std::atomic<bool> used{false}, go{false};
    auto pool = std::make_unique<SlabPool>(opts());
    std::thread t([&, raw = pool.get()] {
        void* b = raw->tryAcquire();
        raw->release(b);                     // cached in this thread's slot
        used.store(true, std::memory_order_release);
        while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
    });
    while (!used.load(std::memory_order_acquire)) std::this_thread::yield();
    pool.reset();                            // t no longer touches the pool, but its slot still points at it
    go.store(true, std::memory_order_release);
    t.join();                                // t's exit hook must see the pool is dead and drop the pointers
    CHECK(true);
}

TEST(releasesDuringThreadTeardownDoNotRebindTheCache) {
    // A thread_local whose destructor releases a block runs after (or before) the pool's own thread cache is torn down,
    // depending on construction order; either order must be safe, and the pool must stay consistent afterwards.
    SlabPool pool(opts());
    struct Late {
        SlabPool* pool;
        void* block = nullptr;
        ~Late() { if (block) pool->release(block); }
    };
    for (int round = 0; round < 50; ++round) {
        std::thread([&] {
            static thread_local Late late{&pool};      // constructed on first use, destroyed in reverse order of construction
            late.pool = &pool;
            void* first = pool.tryAcquire();            // creates this thread's cache slot after `late`
            late.block = pool.tryAcquire();
            pool.release(first);
        }).join();
    }
    CHECK_EQ(pool.stats().blocksInUse, 0u);
    CHECK_EQ(pool.stats().misuse, 0u);
}

TEST(producerAndConsumerOnDifferentThreadsDoNotGrowThePool) {
    SlabPool pool(opts());
    constexpr int kBlocks = 20000;
    std::vector<void*> queue(kBlocks);
    std::atomic<int> produced{0}, consumed{0};
    std::thread consumer([&] {
        for (int i = 0; i < kBlocks; ++i) {
            while (produced.load(std::memory_order_acquire) <= i) std::this_thread::yield();
            CHECK(pool.release(queue[i]));
            consumed.store(i + 1, std::memory_order_release);
        }
    });
    for (int i = 0; i < kBlocks; ++i) {
        while (i - consumed.load(std::memory_order_acquire) > 200) std::this_thread::yield();   // at most ~200 blocks in flight
        queue[i] = pool.tryAcquire();
        CHECK(queue[i] != nullptr);
        produced.store(i + 1, std::memory_order_release);
    }
    consumer.join();
    // 200 in flight + two threads' magazines + a margin: a few slabs, not one per refill.
    CHECK(pool.slabCount() <= 4);
    CHECK_EQ(pool.stats().blocksInUse, 0u);
}

int main() { return tst::runAll("slab_pool"); }

TEST(trimPagesGivesBackPagesOfFreeBlocksAndServesThemAgain) {
    const int misuseBefore = g_misuse.load();
    SlabPoolOptions o = opts(128);
    o.maxSlabs = 256;
    SlabPool pool(o);
    std::vector<unsigned char*> blocks;
    for (int i = 0; i < 40000; ++i) {
        auto* p = static_cast<unsigned char*>(pool.tryAcquire());
        CHECK(p != nullptr);
        std::memset(p, i & 0xFF, 128);
        blocks.push_back(p);
    }
    // One in three pages' worth stays in use (every 97th with 4 KiB pages, every 385th with 16 KiB): the pages that hold
    // one keep their bytes, and the two between are free.
    const int every = int(3 * sys::pageSize() / 128 + 1);
    std::vector<std::pair<unsigned char*, int>> kept;
    for (int i = 0; i < 40000; ++i) {
        if (i % every == 0)
            kept.push_back({blocks[i], i & 0xFF});
        else
            CHECK(pool.release(blocks[i]));
    }
    const std::size_t given = pool.trimPages();
    CHECK(given > (2u << 20));   // most of the ~5 MiB of free blocks are on pages with nothing in use
    CHECK_EQ(pool.trimPages(), 0u);   // nothing came back since
    for (const auto& k : kept)
        for (int j = 0; j < 128; ++j)
            CHECK_EQ(int(k.first[j]), k.second);
    // All of them are handed out again, each once, before a slab is mapped.
    const auto maps = pool.stats().mapCalls;
    std::set<void*> seen;
    for (const auto& k : kept)
        seen.insert(k.first);
    for (int i = 0; i < 40000 - int(kept.size()); ++i) {
        auto* p = static_cast<unsigned char*>(pool.tryAcquire());
        CHECK(p != nullptr);
        CHECK(seen.insert(p).second);
        std::memset(p, 0x5A, 128);
    }
    CHECK_EQ(pool.stats().mapCalls, maps);
    CHECK_EQ(g_misuse.load(), misuseBefore);
}

TEST(trimPagesWhileOtherThreadsAllocate) {
    const int misuseBefore = g_misuse.load();
    SlabPoolOptions o = opts(128);
    o.maxSlabs = 1024;
    SlabPool pool(o);
    std::atomic<bool> stop{false};
    std::atomic<int> bad{0};
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t)
        workers.emplace_back([&, t] {
            std::vector<unsigned char*> mine;
            unsigned seed = 12345u + unsigned(t);
            for (int round = 0; round < 60 && !stop.load(); ++round) {
                for (int i = 0; i < 3000; ++i) {
                    auto* p = static_cast<unsigned char*>(pool.tryAcquire());
                    if (!p)
                        break;
                    std::memset(p, t + 1, 128);
                    mine.push_back(p);
                }
                for (unsigned char* p : mine)
                    for (int j = 0; j < 128; j += 31)
                        if (p[j] != t + 1)
                            ++bad;
                // Free most of them, in a scattered order.
                std::vector<unsigned char*> left;
                for (unsigned char* p : mine) {
                    seed = seed * 1103515245u + 12345u;
                    if ((seed >> 16) % 8)
                        pool.release(p);
                    else
                        left.push_back(p);
                }
                mine.swap(left);
            }
            for (unsigned char* p : mine)
                pool.release(p);
        });
    std::thread trimmer([&] {
        while (!stop.load()) {
            pool.trimPages();
            std::this_thread::yield();
        }
    });
    for (std::thread& w : workers)
        w.join();
    stop = true;
    trimmer.join();
    CHECK_EQ(bad.load(), 0);
    CHECK_EQ(g_misuse.load(), misuseBefore);
}

// Slabs whose blocks are all free leave their class, and the next class takes them from the source.
TEST(emptySlabsPassToAnotherSizeClass) {
    mem::PoolOptions o;
    o.classes = mem::ClassTable::pow2(256, std::size_t{1} << 20);
    o.smallLimit = 4096;
    o.slabBytes = std::size_t{64} << 10;
    o.threadCacheBlocks = 0;
    mem::SizeClassPool pool(o);
    for (int round = 0; round < 3; ++round) {
        std::set<std::uintptr_t> slabs;
        std::vector<mem::SizeClassPool::Block> blocks;
        for (const std::size_t bytes : {std::size_t{256}, std::size_t{4096}}) {
            for (int i = 0; i < 2000 * 256 / static_cast<int>(bytes); ++i) {
                blocks.push_back(pool.acquire(bytes));
                std::memset(blocks.back().data, 0x5A, bytes);
                const auto slab = reinterpret_cast<std::uintptr_t>(blocks.back().data) & ~(o.slabBytes - 1);
                if (bytes == 256)
                    slabs.insert(slab);
            }
            std::size_t shared = 0;
            for (const auto& b : blocks)
                shared += slabs.count(reinterpret_cast<std::uintptr_t>(b.data) & ~(o.slabBytes - 1));
            if (bytes == 4096)
                CHECK(shared > 0);
            for (const auto& b : blocks)
                pool.release(b);
            blocks.clear();
            pool.trim(true);
        }
    }
    CHECK_EQ(pool.stats().blocksInUse, std::uint64_t{0});
}
