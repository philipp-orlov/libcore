// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// A pool whose second worker cannot be started: the constructor joins the first and rethrows. This executable replaces
// the global operator new to make one chosen allocation of the constructing thread fail.

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <thread>

#include "mini_test.hpp"
#include "sched/thread_pool.hpp"

namespace {
thread_local long t_counted = -1;   // allocations of this thread since counting began; -1 = not counting
thread_local long t_failAt = -1;    // the allocation (by that count) that throws; -1 = none
}  // namespace

void* operator new(std::size_t n) {
    if (t_counted >= 0 && t_counted++ == t_failAt)
        throw std::bad_alloc();
    if (void* p = std::malloc(n ? n : 1))
        return p;
    throw std::bad_alloc();
}
void* operator new(std::size_t n, const std::nothrow_t&) noexcept { return std::malloc(n ? n : 1); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

namespace {
long allocationsToConstruct(unsigned threads) {
    t_counted = 0;
    long n = 0;
    {
        sched::ThreadPool pool({threads, 4});
        n = t_counted;
        t_counted = -1;
    }
    return n;
}
}  // namespace

TEST(failedWorkerStartIsReportedAndJoinsTheOthers) {
    const long one = allocationsToConstruct(1), two = allocationsToConstruct(2);
    const long perWorker = two - one;
    if (perWorker <= 0) {
        std::fprintf(stderr, "  (starting a thread allocates nothing here: nothing to inject)\n");
        return;
    }
    // The first allocation made for the second worker fails.
    bool caught = false;
    t_counted = 0;
    t_failAt = one;
    try {
        sched::ThreadPool pool({2, 4});
    } catch (const std::bad_alloc&) {
        caught = true;
    }
    t_counted = -1;
    t_failAt = -1;
    CHECK(caught);   // and the process is still here: no joinable thread was destroyed

    // Nothing is left behind: a later pool of the same shape starts and runs normally.
    sched::ThreadPool pool({2, 4});
    std::atomic<int> n{0};
    CHECK(pool.tryEnqueue([&] { ++n; }));
    pool.shutdown();
    CHECK_EQ(n.load(), 1);
}

int main() { return tst::runAll("thread_pool_start"); }
