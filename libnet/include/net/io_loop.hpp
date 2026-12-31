// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>

#include "base/inline_function.hpp"
#include "sys/net.hpp"

// libnet: proactor-style async I/O interface (moved from libhttp). On Linux this is implemented on top
// of epoll (edge-triggered, registered once per connection; see
// io_loop_epoll.cpp for the tradeoff notes), on Windows on top of IOCP --
// callers never see the difference: AsyncRead / AsyncWrite complete on the
// owning IoLoop's thread. Linux permits bounded inline completion; callers
// must tolerate reentrancy.

namespace net {

using namespace sys;   // socket_t and the small socket helpers the loops call unqualified

struct IoResult
{
    size_t bytes = 0;
    bool ok = true;
    int errorCode = 0;
    // For a read: where the `bytes` landed. The caller's own buffer when it
    // gave one, otherwise a buffer the loop owns, which the caller may read
    // and modify until the callback returns and no longer.
    unsigned char* data = nullptr;
};

using IoCallback = std::function<void(IoResult)>;
// What a loop runs once. A callable of up to 64 bytes that moves without throwing is kept in place, with no allocation; any
// other in a block of its own.
class TaskCallback
{
public:
    TaskCallback() noexcept = default;
    TaskCallback(std::nullptr_t) noexcept {}
    template <class F, class D = std::decay_t<F>,
              class = std::enable_if_t<!std::is_same_v<D, TaskCallback> && std::is_invocable_v<D&>>>
    TaskCallback(F&& f)  // NOLINT: implicit on purpose, like std::function
    {
        if constexpr (std::is_constructible_v<bool, D&>)
            if (!static_cast<bool>(f))  // an empty std::function
                return;
        if constexpr (sizeof(D) <= kInline && alignof(D) <= alignof(std::max_align_t) && std::is_nothrow_move_constructible_v<D>)
            call_ = [f = D(std::forward<F>(f))]() mutable { f(); };
        else
            call_ = [f = std::make_unique<D>(std::forward<F>(f))] { (*f)(); };
    }
    explicit operator bool() const noexcept { return static_cast<bool>(call_); }
    void operator()() { call_(); }

private:
    static constexpr std::size_t kInline = 64;
    base::InlineFunction<void(), kInline> call_;
};
using TimerCallback = TaskCallback;
using AcceptCallback = std::function<void(socket_t)>;

class TcpConnection;
class TcpListener;

// One reactor loop, meant to be run on a single dedicated thread via
// run(). A server creates one IoLoop per worker thread.
class IoLoop
{
public:
    explicit IoLoop(size_t taskCapacity = 1024, size_t timerCapacity = 4096);
    ~IoLoop();
    IoLoop(const IoLoop&) = delete;
    IoLoop& operator=(const IoLoop&) = delete;

    // Blocks, processing I/O events until stop() is called from any thread.
    void run();
    void stop();
    // Processes rounds of events while keepGoing() is true at the start of a round, then returns; may be called again,
    // on the same thread, for as long as stop() has not been called. For an owner that decides from its own state when
    // the loop is done (a runtime whose program has no more work), without closing the loop.
    void runWhile(const std::function<bool()>& keepGoing);

    // Number of completed dispatch rounds (one per wait for events). Only
    // meaningful on the loop's own thread. Lets an owner tell whether an
    // object it recycles was released during the round still in progress --
    // when frames further up the stack may still refer to it -- or earlier.
    uint64_t iteration() const;

    // The steady clock as read at the start of the current dispatch round:
    // a coarse "now" for the many callers per round that only need to know
    // roughly when they run (idle timers, say), without a clock read each.
    std::chrono::steady_clock::time_point now() const;

    // Thread-safe, bounded scheduling on this loop. post throws on full/stopped
    // queues; tryPost returns false.
    void post(TaskCallback callback);
    bool tryPost(TaskCallback callback);
    size_t failedTasks() const;
    // Tasks refused because the queue was full, and tasks waiting now.
    size_t rejectedTasks() const;
    size_t pendingTasks() const;

    // Thread-safe: fires callback once after `delay` from this loop's thread.
    // Returned id can be passed to cancelTimer (best-effort; a timer that
    // already fired or is mid-fire is simply ignored).
    // Timer bookkeeping is preallocated; exhaustion throws. IDs include a
    // generation so cancellation cannot affect a reused timer slot.
    uint64_t addTimer(std::chrono::milliseconds delay, TimerCallback callback);
    void cancelTimer(uint64_t id);
    bool refreshTimer(uint64_t id, std::chrono::milliseconds delay);

    struct Impl;
    Impl* impl() { return impl_.get(); }

    // After a round that had work, wait up to `microseconds` for a task posted from another thread before sleeping: the
    // poster then needs no system call to wake this loop, and this loop none to be woken. For a loop that trades
    // messages with another thread (a worker's). Readiness of descriptors that comes during the wait is seen when it
    // ends. 0, the default, sleeps at once. From any thread. The epoll backend spins; the others ignore it.
    void setSpin(unsigned microseconds);

    // Reserved lane that stays available when the normal task queue is full (stop, close, timers of a shutdown).
    void postControl(TaskCallback callback);

#if defined(_WIN32)
    // Windows: what a caller uses where the epoll backend has FdWatcher. `handle` (opened for overlapped I/O: a pipe,
    // a socket) is tied to the loop's port; each overlapped call on it is then given a Completion, whose `done` runs on
    // the loop's thread when the call completes. False when the system refuses (the handle is not overlapped).
    bool associate(void* handle);
    // Thread-safe: `done` of `completion` runs on the loop's thread as if an operation had completed with `bytes` and
    // `error`. For work done elsewhere (a wait on a process in the system's thread pool, a blocking read on a thread).
    void postCompletion(struct Completion* completion, unsigned long bytes, unsigned long error);
#endif

private:
    std::unique_ptr<Impl> impl_;
};

#if defined(_WIN32)
// One overlapped operation (see IoLoop::associate): the OVERLAPPED to issue the call with, and what runs when it
// completes. `error` is a Win32 error code, 0 on success. `done` is taken out before it runs, so it may destroy the
// Completion; the Completion must otherwise live until then.
struct Completion : OVERLAPPED
{
    std::function<void(unsigned long bytes, unsigned long error)> done;
    // Ready for the next call: the OVERLAPPED cleared (the offset too: set Offset after it for a file).
    void reset() { *static_cast<OVERLAPPED*>(this) = OVERLAPPED{}; }
};
#endif

// A connected, non-blocking TCP socket.
class TcpConnection : public std::enable_shared_from_this<TcpConnection>
{
public:
    TcpConnection(IoLoop& loop, socket_t fd);
    ~TcpConnection();

    // Reads at most bufferCapacity bytes into buffer. callback fires
    // exactly once with bytes read (0 => peer closed) or ok=false on
    // error. Only one asyncRead may be outstanding at a time.
    //
    // With no buffer (nullptr, 0) the bytes land in a buffer the loop owns
    // and IoResult::data says where; they are the caller's to read and
    // modify until the callback returns. This is the mode for input that is
    // consumed on the spot -- it costs the connection no buffer of its own,
    // and it is the mode a backend that hands out its own receive buffers
    // (io_uring) serves natively.
    void asyncRead(unsigned char* buffer, size_t bufferCapacity, IoCallback callback);
    // Withdraws an asyncRead that has not completed: its callback will not run, and nothing is read for it. True
    // when one was withdrawn; false when none was pending, or on a backend whose reads cannot be withdrawn once
    // started (io_uring). For an owner that hands the connection to another reader (TLS after STARTTLS).
    bool cancelRead();

    // Writes exactly `length` bytes from `data`; `data` must stay valid
    // until callback fires. Only one asyncWrite may be outstanding at a time.
    void asyncWrite(const unsigned char* data, size_t length, IoCallback callback);

    // Sends as much of `head` followed by `body` as the socket takes right
    // now, in one call, without queuing anything or keeping either pointer:
    // returns the number of bytes taken (possibly 0), and the caller owns the
    // rest -- typically to hand to asyncWrite from a buffer of its own. Lets
    // a large payload go out straight from the buffer it was received in.
    // Only while no asyncWrite is outstanding. A backend without an
    // immediate send simply returns 0.
    size_t tryWrite(const unsigned char* head, size_t headLength, const unsigned char* body,
                    size_t bodyLength);

    // A hint from the owner: this peer sends requests ahead of the answers
    // (pipelining). The epoll backend then reports the connection edge-
    // triggered, which serves such a peer faster; level triggering serves one
    // that waits for each answer faster. Other backends ignore it.
    void preferEdgeTriggered();

    void close();
    bool isOpen() const;
    socket_t nativeHandle() const { return fd_; }
    IoLoop& loop() { return loop_; }

    // "host:port" of the peer, resolved on the first call and cached for
    // the life of the connection (an IPv6 host also contains colons, so
    // split on the last one).
    const std::string& peerAddress() const;

    struct Impl;
    Impl* impl() { return impl_.get(); }

private:
    IoLoop& loop_;
    socket_t fd_;
    std::shared_ptr<Impl> impl_;
    mutable std::string peerAddress_;
    mutable bool peerResolved_ = false;
};

// A listening TCP socket bound to a loop. Pass reusePort=true on Linux to
// let multiple loops (one per worker thread) each accept independently via
// SO_REUSEPORT, avoiding a single shared accept-lock bottleneck.
class TcpListener
{
public:
    TcpListener(IoLoop& loop, const std::string& host, uint16_t port, bool reusePort);
    ~TcpListener();

    // Begins accepting; onAccept fires for every new connection for the
    // lifetime of the listener (it re-arms itself automatically).
    void asyncAccept(AcceptCallback onAccept);
    void close();
    // The port the socket is bound to: the one the system chose when port 0 was asked. 0 once closed.
    uint16_t localPort() const;

    struct Impl;
    Impl* impl() { return impl_.get(); }

private:
    IoLoop& loop_;
    std::shared_ptr<Impl> impl_;
};

// Readiness of a descriptor the caller owns and keeps open (a pipe, a pidfd, a signalfd, a terminal): the
// callback runs on the loop's thread for as long as the watcher is started and the descriptor is ready
// (level-triggered: read or write until EAGAIN, or the callback comes again). The callback may stop or
// destroy the watcher. On Windows start() throws std::logic_error.
class FdWatcher
{
public:
    enum Events : uint32_t
    {
        Readable = 1,
        Writable = 2,
        Hangup = 4,  // reported, not asked for: the other end closed
        Error = 8,   // reported, not asked for
    };

    FdWatcher(IoLoop& loop, int fd);
    ~FdWatcher();
    FdWatcher(const FdWatcher&) = delete;
    FdWatcher& operator=(const FdWatcher&) = delete;

    // Watch for `events` (Readable, Writable or both); a second call changes what is watched and the callback.
    void start(uint32_t events, std::function<void(uint32_t events)> callback);
    void stop();
    int fd() const noexcept { return fd_; }

    struct Impl;

private:
    IoLoop& loop_;
    int fd_;
    std::shared_ptr<Impl> impl_;
};

}  // namespace net
