// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sched/thread_pool.hpp"

#include <algorithm>

#if defined(__linux__)
#include <pthread.h>
#include <sched.h>
#elif defined(_WIN32)
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "sys/cpu.hpp"
#include "sys/wait.hpp"

namespace sched {

namespace {
thread_local bool t_onWorker = false;
std::size_t ceilPow2(std::size_t v) {
    std::size_t p = 2;
    while (p < v)
        p <<= 1;
    return p;
}
}  // namespace

bool ThreadPool::onWorkerThread() noexcept { return t_onWorker; }

ThreadPool::ThreadPool(ThreadPoolOptions options) : options_(std::move(options)) {
    const std::size_t cap = ceilPow2(options_.queueCapacity);
    mask_ = cap - 1;
    cells_.reset(new Cell[cap]);
    for (std::size_t i = 0; i < cap; ++i)
        cells_[i].seq.store(i, std::memory_order_relaxed);
    unsigned n = options_.threads ? options_.threads : sys::cpuTopology().performance;
    n = std::max(1u, n);
    workers_.reserve(n);
    try {
        for (unsigned i = 0; i < n; ++i)
            workers_.emplace_back([this, i] { workerLoop(i); });
    } catch (...) {
        // The destructor does not run for a constructor that throws, and a joinable std::thread that is destroyed
        // ends the process: stop and join the workers already started, then let the caller see the error.
        stopAndJoin();
        throw;
    }
}

ThreadPool::~ThreadPool() { shutdown(); }

ThreadPool::Slot ThreadPool::reserve() noexcept {
    std::uint64_t pos = enqueuePos_.load(std::memory_order_relaxed);
    for (;;) {
        if (pos & kClosed) {
            rejected_.fetch_add(1, std::memory_order_relaxed);
            return {nullptr, 0};
        }
        Cell& cell = cells_[pos & mask_];
        const std::uint64_t seq = cell.seq.load(std::memory_order_acquire);
        const std::int64_t diff = static_cast<std::int64_t>(seq - pos);
        if (diff == 0) {
            // Fails (and reloads) if shutdown() set kClosed since the load: the close and the reservation are
            // ordered on this one atomic.
            if (enqueuePos_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed))
                return {&cell, pos};
        } else if (diff < 0) {
            rejected_.fetch_add(1, std::memory_order_relaxed);
            return {nullptr, 0};   // full
        } else {
            pos = enqueuePos_.load(std::memory_order_relaxed);
        }
    }
}

void ThreadPool::publish(Slot slot) noexcept {
    slot.cell->seq.store(slot.pos + 1, std::memory_order_release);
    notifyOne();
}

void ThreadPool::abandon(Slot slot) noexcept {
    rejected_.fetch_add(1, std::memory_order_relaxed);
    slot.cell->task.reset();
    slot.cell->seq.store(slot.pos + 1, std::memory_order_release);
    notifyOne();
}

bool ThreadPool::pop(Task& out) noexcept {
    std::uint64_t pos = dequeuePos_.load(std::memory_order_relaxed);
    for (;;) {
        Cell& cell = cells_[pos & mask_];
        const std::uint64_t seq = cell.seq.load(std::memory_order_acquire);
        const std::int64_t diff = static_cast<std::int64_t>(seq - (pos + 1));
        if (diff == 0) {
            if (dequeuePos_.compare_exchange_weak(pos, pos + 1, std::memory_order_relaxed)) {
                out = std::move(cell.task);
                cell.seq.store(pos + mask_ + 1, std::memory_order_release);
                return true;
            }
        } else if (diff < 0) {
            return false;   // empty
        } else {
            pos = dequeuePos_.load(std::memory_order_relaxed);
        }
    }
}

void ThreadPool::notifyOne() noexcept {
    // Pairs with the sleeper's "announce, then re-check the queue": a worker that announced itself before our push
    // is seen here; one that announces after finds our task when it re-checks.
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (sleepers_.load(std::memory_order_relaxed) != 0) {
        wakeWord_.fetch_add(1, std::memory_order_release);
        sys::wakeOne(wakeWord_);
    }
}

std::size_t ThreadPool::pendingTasks() const noexcept {
    const std::uint64_t e = enqueuePos_.load(std::memory_order_relaxed) & ~kClosed;
    const std::uint64_t d = dequeuePos_.load(std::memory_order_relaxed);
    return e >= d ? static_cast<std::size_t>(e - d) : 0;
}

bool ThreadPool::tryEnqueueBoxed(std::function<void()> f) {
    struct Boxed {
        std::function<void()> fn;
    };
    const Slot slot = reserve();   // first, so that a rejected task costs no allocation
    if (!slot.cell)
        return false;
    Boxed* box;
    try {
        box = new Boxed{std::move(f)};
    } catch (...) {
        abandon(slot);
        throw;
    }
    boxed_.fetch_add(1, std::memory_order_relaxed);
    slot.cell->task = Task([box] {
        std::unique_ptr<Boxed> owner(box);
        owner->fn();
    });
    publish(slot);
    return true;
}

void ThreadPool::run(Task& task) noexcept {
    if (!task)
        return;   // a slot whose task could not be constructed
    try {
        task();
    } catch (...) {
        failed_.fetch_add(1, std::memory_order_relaxed);
    }
    task = Task();   // release captures now
    executed_.fetch_add(1, std::memory_order_relaxed);
}

void ThreadPool::workerLoop(unsigned index) {
    t_onWorker = true;
#if defined(__linux__)
    {
        std::string name = options_.namePrefix + "-" + std::to_string(index);
        name.resize(std::min<std::size_t>(name.size(), 15));
        pthread_setname_np(pthread_self(), name.c_str());
    }
#elif defined(__APPLE__)
    pthread_setname_np((options_.namePrefix + "-" + std::to_string(index)).c_str());
#elif defined(_WIN32)
    {
        // (From a buffer on the stack: a worker may start inside someone's count of allocations.)
        wchar_t name[64];
        ::_snwprintf_s(name, _TRUNCATE, L"%hs-%u", options_.namePrefix.c_str(), index);
        ::SetThreadDescription(::GetCurrentThread(), name);
    }
#endif
    if (!options_.cpus.empty())
        sys::pinThisThread(options_.cpus[index % options_.cpus.size()]);

    Task task;
    for (;;) {
        if (pop(task)) {
            run(task);
            continue;
        }
        // Spin, then park.
        if (options_.spin.count() > 0) {
            const auto until = std::chrono::steady_clock::now() + options_.spin;
            bool got = false;
            while (std::chrono::steady_clock::now() < until) {
                if (pendingTasks() != 0) { got = true; break; }
                base::cpuRelax();
            }
            if (got)
                continue;
        }
        const std::uint32_t ticket = wakeWord_.load(std::memory_order_acquire);
        sleepers_.fetch_add(1, std::memory_order_seq_cst);
        if (pop(task)) {
            sleepers_.fetch_sub(1, std::memory_order_relaxed);
            run(task);
            continue;
        }
        const std::uint64_t enq = enqueuePos_.load(std::memory_order_acquire);
        if (enq & kClosed) {
            sleepers_.fetch_sub(1, std::memory_order_relaxed);
            // Closed: no position past enq can be reserved any more. Leave once every reserved position has been
            // taken; a producer may still be filling one it reserved before the close, so wait for it.
            if (dequeuePos_.load(std::memory_order_acquire) == (enq & ~kClosed))
                return;
            std::this_thread::yield();
            continue;
        }
        sys::waitOnAddress(wakeWord_, ticket);
        sleepers_.fetch_sub(1, std::memory_order_relaxed);
    }
}

void ThreadPool::stopAndJoin() noexcept {
    enqueuePos_.fetch_or(kClosed, std::memory_order_acq_rel);
    wakeWord_.fetch_add(1, std::memory_order_release);
    sys::wakeAll(wakeWord_);
    for (std::thread& t : workers_)
        if (t.joinable())
            t.join();
    workers_.clear();
}

void ThreadPool::shutdown() {
    if (workers_.empty())
        return;
    stopAndJoin();
}

}  // namespace sched
