// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sys/process.hpp on Windows, on sys::spawnChild. The child is in a job object, so terminate() ends what it spawned
// too. A read is overlapped and stays in flight when its time is over; interrupt() sets an event beside it.
#include "sys/process.hpp"

#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <utility>

#include "base/status.hpp"
#include "sys/child.hpp"
#include "sys/errno.hpp"

namespace sys {

struct Process::Windows {
    HANDLE job = nullptr;
    HANDLE wake = nullptr;
    OVERLAPPED read{};
    bool reading = false;
    char buffer[4096];
    std::size_t start = 0, end = 0;  // bytes of `buffer` not yet handed out
};

namespace {
[[noreturn]] void fail(const std::string& what, int e) {
    throw base::Error(base::Code::Internal, errnoMessage(what.c_str(), e), static_cast<std::uint32_t>(e));
}
}  // namespace

Process Process::spawn(const Options& options) {
    if (options.argv.empty())
        throw base::Error(base::Code::InvalidArgument, "Process::spawn: empty argv");
    Process p;
    p.windows_ = new Windows;
    p.windows_->job = ::CreateJobObjectW(nullptr, nullptr);
    p.windows_->wake = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    p.windows_->read.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);

    SpawnOptions o;
    o.argv = options.argv;
    o.stdio[1] = SpawnOptions::Stdio::Pipe;
    o.mergeStderr = options.mergeStderr;
    if (options.newProcessGroup)
        o.job = p.windows_->job;
    SpawnResult child;
    if (const int e = spawnChild(o, child))
        fail("CreateProcess " + options.argv[0], e);
    p.pid_ = child.pid;
    p.outFd_ = child.stdoutFd;
    p.groupLeader_ = options.newProcessGroup;
    return p;
}

Process::Process(Process&& o) noexcept
    : pid_(o.pid_), outFd_(o.outFd_), groupLeader_(o.groupLeader_), exitCode_(o.exitCode_),
      interrupted_(o.interrupted_.load()), pending_(std::move(o.pending_)), windows_(std::exchange(o.windows_, nullptr)) {
    o.pid_ = -1;
    o.outFd_ = -1;
}

Process& Process::operator=(Process&& o) noexcept {
    if (this != &o) {
        terminate();
        closeAll();
        pid_ = std::exchange(o.pid_, -1);
        outFd_ = std::exchange(o.outFd_, -1);
        groupLeader_ = o.groupLeader_;
        exitCode_ = o.exitCode_;
        interrupted_.store(o.interrupted_.load());
        pending_ = std::move(o.pending_);
        windows_ = std::exchange(o.windows_, nullptr);
    }
    return *this;
}

Process::~Process() {
    terminate();
    closeAll();
}

void Process::closeAll() noexcept {
    if (windows_) {
        if (windows_->reading) {
            const HANDLE pipe = HANDLE(::_get_osfhandle(outFd_));
            ::CancelIoEx(pipe, &windows_->read);
            DWORD n;
            ::GetOverlappedResult(pipe, &windows_->read, &n, TRUE);
        }
        for (HANDLE h : {windows_->job, windows_->wake, windows_->read.hEvent})
            if (h)
                ::CloseHandle(h);
        delete windows_;
        windows_ = nullptr;
    }
    if (outFd_ >= 0)
        ::_close(outFd_);
    outFd_ = -1;
}

// The next bytes of the child's stdout: their count, 0 at the end of the stream, -1 when the time is over, -2 when
// interrupted.
long Process::readPipe(void* buffer, std::size_t size, std::chrono::milliseconds timeout) {
    Windows& w = *windows_;
    const HANDLE pipe = HANDLE(::_get_osfhandle(outFd_));
    const auto deadline = std::chrono::steady_clock::now() + (timeout.count() < 0 ? std::chrono::hours(24 * 365) : timeout);
    for (;;) {
        if (interrupted_.load(std::memory_order_acquire))
            return -2;
        if (w.start < w.end) {
            const std::size_t n = std::min(size, w.end - w.start);
            std::memcpy(buffer, w.buffer + w.start, n);
            w.start += n;
            return static_cast<long>(n);
        }
        if (!w.reading) {
            ::ResetEvent(w.read.hEvent);
            if (!::ReadFile(pipe, w.buffer, sizeof w.buffer, nullptr, &w.read) && ::GetLastError() != ERROR_IO_PENDING)
                return 0;
            w.reading = true;
        }
        DWORD waitMs = INFINITE;
        if (timeout.count() >= 0) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            waitMs = static_cast<DWORD>(std::clamp<long long>(left.count(), 0, 1000000));
        }
        const HANDLE events[2] = {w.read.hEvent, w.wake};
        const DWORD ready = ::WaitForMultipleObjects(2, events, FALSE, waitMs);
        if (ready == WAIT_TIMEOUT)
            return -1;
        if (ready != WAIT_OBJECT_0)
            return -2;
        DWORD n = 0;
        const BOOL ok = ::GetOverlappedResult(pipe, &w.read, &n, FALSE);
        w.reading = false;
        if (!ok || n == 0)
            return 0;
        w.start = 0;
        w.end = n;
    }
}

Process::ReadResult Process::readLine(std::string& out, std::chrono::milliseconds timeout) {
    if (outFd_ < 0)
        return ReadResult::Eof;
    const auto deadline = std::chrono::steady_clock::now() + (timeout.count() < 0 ? std::chrono::hours(24 * 365) : timeout);
    for (;;) {
        const std::size_t newline = pending_.find('\n');
        if (newline != std::string::npos) {
            out.assign(pending_, 0, newline);
            if (!out.empty() && out.back() == '\r')
                out.pop_back();  // a Windows program ends a line with "\r\n"
            pending_.erase(0, newline + 1);
            return ReadResult::Line;
        }
        if (interrupted_.load(std::memory_order_acquire))
            return ReadResult::Interrupted;
        std::chrono::milliseconds left(-1);
        if (timeout.count() >= 0) {
            left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            if (left.count() <= 0)
                return ReadResult::Timeout;
        }
        char buffer[4096];
        const long n = readPipe(buffer, sizeof buffer, left);
        if (n > 0) {
            pending_.append(buffer, static_cast<std::size_t>(n));
            // A child that never prints a newline must not grow this for ever: hand over what there is.
            constexpr std::size_t kMaxLineBytes = 1024 * 1024;
            if (pending_.size() > kMaxLineBytes && pending_.find('\n') == std::string::npos) {
                out.swap(pending_);
                pending_.clear();
                return ReadResult::Line;
            }
        } else if (n == 0) {
            if (pending_.empty())
                return ReadResult::Eof;
            out.swap(pending_);
            pending_.clear();
            return ReadResult::Line;  // last line without a newline
        }
    }
}

long Process::readSome(void* buffer, std::size_t size, std::chrono::milliseconds timeout) {
    if (outFd_ < 0)
        return 0;
    if (!pending_.empty()) {   // bytes already pulled in by a readLine()
        const std::size_t n = std::min(size, pending_.size());
        std::memcpy(buffer, pending_.data(), n);
        pending_.erase(0, n);
        return static_cast<long>(n);
    }
    return readPipe(buffer, size, timeout);
}

void Process::interrupt() noexcept {
    interrupted_.store(true, std::memory_order_release);
    if (windows_)
        ::SetEvent(windows_->wake);
}

void Process::terminate(std::chrono::milliseconds) noexcept {
    if (pid_ <= 0)
        return;
    if (groupLeader_)
        ::TerminateJobObject(windows_->job, 1);
    else
        killChild(static_cast<int>(pid_), SIGTERM);
    wait();
}

int Process::wait() noexcept {
    if (pid_ <= 0)
        return exitCode_;
    ChildStatus status;
    const int e = waitChild(static_cast<int>(pid_), true, status);
    pid_ = -1;
    if (e)
        return -1;
    exitCode_ = status.signal ? 128 + status.signal : status.exitCode;
    return exitCode_;
}

}  // namespace sys
