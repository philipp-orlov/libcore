// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "base/platform.hpp"
#include "net/io_loop.hpp"
#include "sched/task_queue.hpp"
#include "sched/timer_heap.hpp"

#include <sys/event.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <unistd.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <vector>

#include "net/log.hpp"

// macOS backend, built on kqueue. It is the epoll backend (linux/io_loop_epoll.cpp) with kqueue's calls: read that
// file's notes for the design. What differs:
//  - A connection's read filter is added one time with EV_CLEAR (edge-triggered). Its write filter is added only while
//    a write is blocked, and deleted when the write completes.
//  - A user filter wakes the loop: no descriptor is necessary for it.
//  - macOS has no MSG_NOSIGNAL and no accept4: a connection's socket gets SO_NOSIGPIPE, and an accepted socket is made
//    non-blocking and close-on-exec after the accept.

namespace net {

namespace {
constexpr int kMaxSyncDepth = 16;
// What a handler is told about its descriptor.
enum : uint32_t
{
    kIn = 1,   // the read filter fired
    kOut = 2,  // the write filter fired
    kHup = 4,  // EV_EOF: the other end closed
    kErr = 8,  // EV_ERROR
};
// The loop's receive buffer for reads issued without a buffer of their own.
// Each recv() into it completes -- and is consumed by its callback -- before
// the next can happen, so one serves every connection of the loop. Large
// enough for a burst of pipelined requests or a WebSocket frame of tens of
// kilobytes to arrive in one recv().
constexpr size_t kReceiveBufferBytes = 256 * 1024;
thread_local int t_syncDepth = 0;

struct EventHandler
{
    uint64_t token = 0;
    virtual void onEvent(uint32_t events) = 0;
    // Runs from the loop's top level for an operation that was deferred
    // because the synchronous nesting limit had been reached.
    virtual void onDeferred() = 0;
    virtual ~EventHandler() = default;
};

struct SyncDepth
{
    SyncDepth() { ++t_syncDepth; }
    ~SyncDepth() { --t_syncDepth; }
};
}  // namespace


struct IoLoop::Impl
{
    Impl(size_t taskCapacity, size_t timerCapacity) : tasks(taskCapacity), timers(timerCapacity)
    {
        handlers.reserve(1024);
    }
    int kq = -1;
    std::atomic<bool> started{false};
    // True only while the loop thread is, or is about to be, blocked in
    // kevent: the one state in which a poster has to trigger the user filter.
    std::atomic<bool> sleeping{false};
    std::atomic<unsigned> spinUs{0};  // setSpin (read once a round)
    std::thread::id loopThreadId;
    uint64_t iteration = 0;
    std::chrono::steady_clock::time_point roundStart = std::chrono::steady_clock::now();

    sched::BasicTaskQueue<TaskCallback> tasks;
    sched::BasicTimerHeap<TimerCallback> timers;

    // Handlers are referenced from kqueue by a token -- slot index plus a
    // generation -- rather than by pointer, so an event already fetched for a
    // handler that closed (and whose slot may since have been reused) is
    // recognized as stale and dropped. Everything here runs on the loop
    // thread, so the slots hold plain pointers.
    struct EventSlot
    {
        uint32_t generation = 0;
        EventHandler* handler = nullptr;
    };
    std::vector<EventSlot> handlers;
    std::vector<uint32_t> freeSlots;
    // Operations that hit the synchronous nesting limit, run from run()'s
    // top level after the current event batch.
    std::vector<uint64_t> deferred;
    std::vector<uint64_t> deferredBatch;  // what runDeferred() is working through
    // Objects a callback may have released mid-dispatch while frames below
    // still refer to them (a connection's Impl closed from inside its own
    // completion callback, say), kept alive until the round has finished.
    std::vector<std::shared_ptr<void>> graveyard;
    std::unique_ptr<unsigned char[]> receiveBuffer;  // made by the first read into it
    unsigned char* receiveSpace()
    {
        if (!receiveBuffer)
            receiveBuffer.reset(new unsigned char[kReceiveBufferBytes]);
        return receiveBuffer.get();
    }
    struct kevent events[512];  // of a round
    // While a callback is handed receiveBuffer: a read nested in it (a TLS stream pumped by a send from that callback,
    // say) must not recv into the bytes the callback is still consuming, so it waits for the loop's top level.
    bool receiveBufferBusy = false;

    // One change to the queue's filters. False when the system refuses it.
    bool change(int ident, int16_t filter, uint16_t flags, uint64_t token, uint32_t fflags = 0)
    {
        struct kevent ev;
        EV_SET(&ev, ident, filter, flags, fflags, 0, reinterpret_cast<void*>(static_cast<uintptr_t>(token)));
        return ::kevent(kq, &ev, 1, nullptr, 0, nullptr) == 0;
    }

    uint64_t registerHandler(EventHandler* handler)
    {
        if (handler->token)
            return handler->token;

        uint32_t index;
        if (!freeSlots.empty()) {
            index = freeSlots.back();
            freeSlots.pop_back();
        } else {
            if (handlers.size() >= 0xFFFFFFFEu)
                throw std::runtime_error("reactor registration capacity exhausted");

            index = static_cast<uint32_t>(handlers.size());
            handlers.emplace_back();
        }
        EventSlot& slot = handlers[index];
        if (++slot.generation == 0)
            ++slot.generation;

        slot.handler = handler;
        handler->token = (static_cast<uint64_t>(slot.generation) << 32) | (index + 1u);
        return handler->token;
    }

    EventHandler* findHandler(uint64_t token)
    {
        const size_t index = static_cast<uint32_t>(token) - 1;
        if (index >= handlers.size() || handlers[index].generation != (token >> 32))
            return nullptr;

        return handlers[index].handler;
    }

    void unregisterHandler(EventHandler& handler)
    {
        if (!handler.token)
            return;

        const uint32_t index = static_cast<uint32_t>(handler.token) - 1;
        handlers[index].handler = nullptr;
        freeSlots.push_back(index);
        handler.token = 0;
    }

    void defer(EventHandler& handler)
    {
        deferred.push_back(handler.token);
    }

    void runDeferred()
    {
        // Handlers may defer themselves again while this runs; those wait
        // for the next round. The two vectors trade places, so both keep
        // their capacity also when a handler defers itself every round (a
        // read re-armed from its own callback): no allocation per round.
        deferredBatch.swap(deferred);
        for (uint64_t token : deferredBatch) {
            if (EventHandler* handler = findHandler(token))
                handler->onDeferred();
        }
        deferredBatch.clear();
    }

    // A loop that is awake will see what was just queued when it next checks,
    // which it does right before sleeping; only a sleeping one needs the
    // user filter. The check-then-sleep ordering in run() is what makes skipping
    // the write safe: `sleeping` is raised before the queue and timers are
    // consulted for the final time, so a poster either sees it raised and
    // writes, or its work is seen by that consultation.
    void wakeUp()
    {
        if (!sleeping.load())
            return;

        change(0, EVFILT_USER, 0, 0, NOTE_TRIGGER);
    }

    int computeTimeoutMilliseconds()
    {
        return timers.waitMilliseconds(sched::BasicTimerHeap<TimerCallback>::Clock::now());
    }

    void fireExpiredTimers()
    {
        if (timers.empty())
            return;

        // The first look uses the round's time, not a new clock read: a busy loop does this for every event. A timer
        // that became due while the handlers ran makes the next wait zero and fires in that round.
        auto now = roundStart;
        for (size_t fired = 0; fired < timers.capacity(); ++fired) {
            TimerCallback callback;
            if (!timers.popDue(now, callback))
                break;

            try {
                callback();
            } catch (...) {
                NET_LOG_ERROR("Timer callback threw");
            }
            now = sched::BasicTimerHeap<TimerCallback>::Clock::now();
        }
    }

    void drainPostedTasks()
    {
        if (tasks.hasPending())
            tasks.drain();
    }
};

IoLoop::IoLoop(size_t taskCapacity, size_t timerCapacity)
    : impl_(std::make_unique<Impl>(taskCapacity, timerCapacity))
{
    impl_->kq = kqueue();
    if (impl_->kq < 0)
        throw std::system_error(errno, std::generic_category(), "reactor creation");
    ::fcntl(impl_->kq, F_SETFD, FD_CLOEXEC);
    // The wake-up: token 0, which no handler has.
    impl_->change(0, EVFILT_USER, EV_ADD | EV_CLEAR, 0);
}

IoLoop::~IoLoop()
{
    // Timers and tasks may hold the last reference to a connection, which then closes: with all of the loop still there.
    impl_->timers.clear();
    impl_->tasks.clear();
    while (!impl_->graveyard.empty())
        std::vector<std::shared_ptr<void>>().swap(impl_->graveyard);

    if (impl_->kq >= 0)
        ::close(impl_->kq);
}

uint64_t IoLoop::iteration() const
{
    return impl_->iteration;
}

std::chrono::steady_clock::time_point IoLoop::now() const
{
    return impl_->roundStart;
}

void IoLoop::run()
{
    if (impl_->started.exchange(true))
        throw std::logic_error("IoLoop::run may only be called once");
    runWhile(nullptr);
}

void IoLoop::runWhile(const std::function<bool()>& keepGoing)
{
    impl_->started.store(true);

    impl_->loopThreadId = std::this_thread::get_id();
    struct kevent(&events)[512] = impl_->events;

    bool hadWork = false;  // the round before ran an event or a task
    // Spins in vain, each counted twice, less the others: the more there are, the more of the next spins are left out, up
    // to 63. A loop whose tasks often come further apart than the spin so spends next to nothing on it.
    unsigned misses = 0, skipSpins = 0;
    // A round that has tasks already asks the kernel for events only when it did not for this long: the call costs more
    // than most tasks, and a loop that trades messages with other threads has a task nearly every round.
    constexpr auto kPollEvery = std::chrono::microseconds(50);
    auto lastPoll = std::chrono::steady_clock::time_point{};
    while ((!impl_->tasks.closed() || impl_->tasks.hasPending()) && (!keepGoing || keepGoing())) {
        const unsigned spinUs = impl_->spinUs.load(std::memory_order_relaxed);
        if (spinUs && hadWork && impl_->deferred.empty() && !impl_->tasks.hasPending() && (!skipSpins || !skipSpins--)) {
            // (`sleeping` is down: a poster queues and writes nothing.)
            const auto until = std::chrono::steady_clock::now() + std::chrono::microseconds(spinUs);
            while (!impl_->tasks.hasPending() && std::chrono::steady_clock::now() < until)
                base::cpuRelax();
            misses = impl_->tasks.hasPending() ? misses - (misses > 0) : std::min(misses + 2, 6u);
            skipSpins = (1u << misses) - 1;
        }
        const auto ready = [&] { return !impl_->deferred.empty() || impl_->tasks.hasPending() || impl_->tasks.closed(); };
        int n = 0;
        const bool polled = !ready() || impl_->roundStart >= lastPoll + kPollEvery;
        if (polled) {
            int timeoutMs = 0;
            if (!ready()) {
                impl_->sleeping.store(true);
                // Consulted after `sleeping` is raised -- see Impl::wakeUp.
                timeoutMs = ready() ? 0 : impl_->computeTimeoutMilliseconds();
            }
            timespec wait{};
            wait.tv_sec = timeoutMs / 1000;
            wait.tv_nsec = long(timeoutMs % 1000) * 1000000;
            n = ::kevent(impl_->kq, nullptr, 0, events, static_cast<int>(std::size(events)), timeoutMs < 0 ? nullptr : &wait);
            impl_->sleeping.store(false);
        }
        hadWork = n > 0 || impl_->tasks.hasPending();
        ++impl_->iteration;
        impl_->roundStart = std::chrono::steady_clock::now();
        if (polled)
            lastPoll = impl_->roundStart;
        if (n < 0) {
            if (errno == EINTR)
                continue;

            NET_LOG_ERROR("kevent failed: %s", std::strerror(errno));
            break;
        }
        // The read filters of the round first, then the write filters: an accepted connection is then seen before the
        // end of the connect that made it, as epoll reports them (kqueue gives no order).
        for (int pass = 0; pass < 2; ++pass) {
            for (int i = 0; i < n; ++i) {
                const struct kevent& ev = events[i];
                const uint64_t token = reinterpret_cast<uintptr_t>(ev.udata);
                if (token == 0 || (ev.filter == EVFILT_WRITE) != (pass == 1))
                    continue;  // (token 0: the wake-up, which EV_CLEAR resets)
                uint32_t bits = ev.filter == EVFILT_WRITE ? kOut : kIn;
                if (ev.flags & EV_EOF)
                    bits |= kHup;
                if (ev.flags & EV_ERROR)
                    bits |= kErr;
                if (EventHandler* handler = impl_->findHandler(token))
                    handler->onEvent(bits);
            }
        }
        if (!impl_->deferred.empty())
            impl_->runDeferred();

        impl_->fireExpiredTimers();
        impl_->drainPostedTasks();
        if (!impl_->graveyard.empty())
            impl_->graveyard.clear();
    }
}

void IoLoop::setSpin(unsigned microseconds)
{
    impl_->spinUs.store(microseconds, std::memory_order_relaxed);
}

void IoLoop::stop()
{
    impl_->tasks.close();
    impl_->wakeUp();
}

void IoLoop::post(TaskCallback callback)
{
    if (!tryPost(std::move(callback)))
        throw std::runtime_error("reactor task queue is full or stopped");
}

bool IoLoop::tryPost(TaskCallback callback)
{
    if (!impl_->tasks.tryPush(std::move(callback)))
        return false;

    impl_->wakeUp();
    return true;
}

void IoLoop::postControl(TaskCallback callback)
{
    if (!impl_->tasks.tryPush(std::move(callback), true))
        throw std::runtime_error("reactor control queue is full or stopped");

    impl_->wakeUp();
}

size_t IoLoop::failedTasks() const
{
    return impl_->tasks.failedTasks();
}

size_t IoLoop::rejectedTasks() const
{
    return impl_->tasks.rejectedTasks();
}

size_t IoLoop::pendingTasks() const
{
    return impl_->tasks.pendingTasks();
}

uint64_t IoLoop::addTimer(std::chrono::milliseconds delay, TimerCallback callback)
{
    const uint64_t id =
        impl_->timers.tryAdd(sched::BasicTimerHeap<TimerCallback>::after(delay), std::move(callback));
    if (!id)
        throw std::runtime_error("reactor timer capacity exhausted");

    impl_->wakeUp();
    return id;
}

void IoLoop::cancelTimer(uint64_t id)
{
    impl_->timers.cancel(id);
}

bool IoLoop::refreshTimer(uint64_t id, std::chrono::milliseconds delay)
{
    if (!impl_->timers.refresh(id, sched::BasicTimerHeap<TimerCallback>::after(delay)))
        return false;

    impl_->wakeUp();
    return true;
}

// ---------------------------------------------------------------------
// TcpConnection
// ---------------------------------------------------------------------

// Marks the loop's receive buffer as being consumed for a scope (see IoLoop::Impl::receiveBufferBusy).
struct ReceiveBufferUse
{
    ReceiveBufferUse(IoLoop::Impl& loop, bool active) : loop_(active ? &loop : nullptr)
    {
        if (loop_)
            loop_->receiveBufferBusy = true;
    }
    ~ReceiveBufferUse()
    {
        if (loop_)
            loop_->receiveBufferBusy = false;
    }
    ReceiveBufferUse(const ReceiveBufferUse&) = delete;
    ReceiveBufferUse& operator=(const ReceiveBufferUse&) = delete;

private:
    IoLoop::Impl* loop_;
};

struct TcpConnection::Impl : EventHandler
{
    IoLoop& loop;
    socket_t fd;
    bool registered = false;   // the read filter is in the queue
    bool writeInterest = false;  // the write filter is in the queue
    bool closed = false;
    // Believed-ready flags; see the design notes at the top of the file.
    bool readable = true;
    bool writable = true;
    bool deferred = false;
    // kqueue has reported the peer's end. A short read then does not mean there is nothing left: the end is still to be
    // read, and with edge triggering no new event would say so.
    bool peerHungUp = false;

    unsigned char* readBuf = nullptr;
    size_t readCap = 0;
    IoCallback readCallback;
    bool readPending = false;

    const unsigned char* writeBuf = nullptr;
    size_t writeLen = 0;
    size_t writeOffset = 0;
    IoCallback writeCallback;
    bool writePending = false;

    explicit Impl(IoLoop& l, socket_t f) : loop(l), fd(f) {}

    void registerWithLoop()
    {
        if (!loop.impl()->change(fd, EVFILT_READ, EV_ADD | EV_CLEAR, loop.impl()->registerHandler(this))) {
            const int error = errno;
            loop.impl()->unregisterHandler(*this);
            throw std::system_error(error, std::generic_category(), "kevent");
        }
        registered = true;
    }

    void setWriteInterest(bool on)
    {
        if (on == writeInterest || !registered)
            return;

        if (loop.impl()->change(fd, EVFILT_WRITE, on ? EV_ADD | EV_CLEAR : EV_DELETE, token))
            writeInterest = on;
    }

    void attemptRead()
    {
        if (!readPending || closed || !readable)
            return;

        if (!readBuf && loop.impl()->receiveBufferBusy) {
            if (!deferred) {
                deferred = true;
                loop.impl()->defer(*this);
            }
            return;
        }
        unsigned char* target = readBuf ? readBuf : loop.impl()->receiveSpace();
        const size_t capacity = readBuf ? readCap : kReceiveBufferBytes;
        ssize_t n;
        do {
            n = ::recv(fd, target, capacity, 0);
        } while (n < 0 && errno == EINTR);
        if (n >= 0) {
            if (static_cast<size_t>(n) < capacity && !peerHungUp)
                readable = false;

            readPending = false;
            auto callback = std::move(readCallback);
            readCallback = nullptr;
            SyncDepth depth;
            ReceiveBufferUse use(*loop.impl(), !readBuf);
            callback(IoResult{static_cast<size_t>(n), true, 0, target});
        } else {
            int err = errno;
            if (wouldBlock(err)) {
                readable = false;
            } else {
                readPending = false;
                auto callback = std::move(readCallback);
                readCallback = nullptr;
                SyncDepth depth;
                callback(IoResult{0, false, err});
            }
        }
    }

    void attemptWrite()
    {
        if (!writePending || closed || !writable)
            return;

        ssize_t n;
        do {
            n = ::send(fd, writeBuf + writeOffset, writeLen - writeOffset,
#ifdef MSG_NOSIGNAL
                       MSG_NOSIGNAL
#else
                       0
#endif
            );
        } while (n < 0 && errno == EINTR);
        if (n >= 0) {
            writeOffset += static_cast<size_t>(n);
            if (writeOffset >= writeLen) {
                writePending = false;
                setWriteInterest(false);
                auto callback = std::move(writeCallback);
                writeCallback = nullptr;
                SyncDepth depth;
                callback(IoResult{writeLen, true, 0});
            } else {
                // A short send means the socket buffer is full.
                writable = false;
                setWriteInterest(true);
            }
        } else {
            int err = errno;
            if (wouldBlock(err)) {
                writable = false;
                setWriteInterest(true);
            } else {
                writePending = false;
                setWriteInterest(false);
                auto callback = std::move(writeCallback);
                writeCallback = nullptr;
                SyncDepth depth;
                callback(IoResult{writeOffset, false, err});
            }
        }
    }

    void onEvent(uint32_t events) override
    {
        // Errors and hangups are surfaced by the syscalls themselves: a read
        // returns 0 (orderly EOF) or fails, a write fails with EPIPE or
        // ECONNRESET. Marking both directions ready is all that is needed
        // for a pending operation to run into that.
        if (events & (kIn | kHup | kErr))
            readable = true;
        if (events & kHup)
            peerHungUp = true;

        if (events & (kOut | kHup | kErr))
            writable = true;

        if (readPending)
            attemptRead();

        if (writePending && !closed)
            attemptWrite();
    }

    void onDeferred() override
    {
        deferred = false;
        attemptRead();
        if (!closed)
            attemptWrite();
    }

    // Past the nesting limit, the attempt runs from the loop's top level
    // instead of here.
    void attemptOrDefer(void (Impl::*attempt)())
    {
        if (t_syncDepth < kMaxSyncDepth) {
            (this->*attempt)();
            return;
        }
        if (!deferred) {
            deferred = true;
            loop.impl()->defer(*this);
        }
    }
};

TcpConnection::TcpConnection(IoLoop& loop, socket_t fd)
    : loop_(loop), fd_(fd), impl_(std::make_shared<Impl>(loop, fd))
{
    setNonBlocking(fd_);
    setTcpNoDelay(fd_);
    const int on = 1;
    ::setsockopt(fd_, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
    impl_->registerWithLoop();
}

TcpConnection::~TcpConnection()
{
    close();
}

void TcpConnection::asyncRead(unsigned char* buffer, size_t bufferCapacity, IoCallback callback)
{
    Impl& impl = *impl_;
    if (impl.readPending)
        throw std::logic_error("read already pending");

    if (impl.closed) {
        callback(IoResult{0, false, EBADF});
        return;
    }
    impl.readBuf = buffer;
    impl.readCap = bufferCapacity;
    impl.readCallback = std::move(callback);
    impl.readPending = true;
    impl.attemptOrDefer(&Impl::attemptRead);
}

bool TcpConnection::cancelRead()
{
    Impl& impl = *impl_;
    if (!impl.readPending)
        return false;
    // attemptRead and a deferred retry both look at readPending first.
    impl.readPending = false;
    impl.readCallback = nullptr;
    return true;
}

void TcpConnection::asyncWrite(const unsigned char* data, size_t length, IoCallback callback)
{
    Impl& impl = *impl_;
    if (impl.writePending)
        throw std::logic_error("write already pending");

    if (impl.closed) {
        callback(IoResult{0, false, EBADF});
        return;
    }
    if (length == 0) {
        callback(IoResult{0, true, 0});
        return;
    }
    impl.writeBuf = data;
    impl.writeLen = length;
    impl.writeOffset = 0;
    impl.writeCallback = std::move(callback);
    impl.writePending = true;
    impl.attemptOrDefer(&Impl::attemptWrite);
}

size_t TcpConnection::tryWrite(const unsigned char* head, size_t headLength,
                               const unsigned char* body, size_t bodyLength)
{
    Impl& impl = *impl_;
    if (impl.writePending || impl.closed || !impl.writable)
        return 0;

    iovec parts[2];
    parts[0].iov_base = const_cast<unsigned char*>(head);
    parts[0].iov_len = headLength;
    parts[1].iov_base = const_cast<unsigned char*>(body);
    parts[1].iov_len = bodyLength;
    msghdr message{};
    message.msg_iov = parts;
    message.msg_iovlen = 2;
    ssize_t n;
    do {
        n = ::sendmsg(fd_, &message,
#ifdef MSG_NOSIGNAL
                      MSG_NOSIGNAL
#else
                      0
#endif
        );
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        // Any other failure is left for the asyncWrite that follows to
        // report through its callback.
        if (wouldBlock(errno)) {
            impl.writable = false;
            impl.setWriteInterest(true);
        }
        return 0;
    }
    if (static_cast<size_t>(n) < headLength + bodyLength) {
        impl.writable = false;
        impl.setWriteInterest(true);
    }
    return static_cast<size_t>(n);
}

void TcpConnection::preferEdgeTriggered() {}

void TcpConnection::close()
{
    Impl& impl = *impl_;
    if (impl.closed && fd_ == kInvalidSocket)
        return;

    // A completion callback below may drop the last reference to this
    // connection while Impl frames are still on the stack; the loop keeps
    // the Impl until the round is over.
    loop_.impl()->graveyard.push_back(impl_);
    if (impl.registered) {
        loop_.impl()->change(fd_, EVFILT_READ, EV_DELETE, 0);
        if (impl.writeInterest)
            loop_.impl()->change(fd_, EVFILT_WRITE, EV_DELETE, 0);
        impl.registered = false;
        impl.writeInterest = false;
    }
    impl.closed = true;
    loop_.impl()->unregisterHandler(impl);
    closeSocket(fd_);
    fd_ = kInvalidSocket;

    // Fire any still-pending completions so callbacks holding a reference
    // to the owning session actually release it -- otherwise closing
    // mid-operation would leak the session forever.
    if (impl.readPending) {
        impl.readPending = false;
        auto callback = std::move(impl.readCallback);
        impl.readCallback = nullptr;
        if (callback)
            callback(IoResult{0, false, ECANCELED});
    }
    if (impl.writePending) {
        impl.writePending = false;
        auto callback = std::move(impl.writeCallback);
        impl.writeCallback = nullptr;
        if (callback)
            callback(IoResult{impl.writeOffset, false, ECANCELED});
    }
}

bool TcpConnection::isOpen() const
{
    return !impl_->closed && fd_ != kInvalidSocket;
}

const std::string& TcpConnection::peerAddress() const
{
    if (peerResolved_)
        return peerAddress_;

    peerResolved_ = true;
    sockaddr_storage addr{};
    socklen_t len = sizeof(addr);
    if (fd_ == kInvalidSocket ||
        getpeername(fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0)
        return peerAddress_;

    // getnameinfo makes three heap blocks for each call here, and a server calls this for each connection. An
    // address with no scope needs only inet_ntop, which gives the same text.
    const auto* in4 = reinterpret_cast<const sockaddr_in*>(&addr);
    const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&addr);
    if (addr.ss_family == AF_INET || (addr.ss_family == AF_INET6 && in6->sin6_scope_id == 0)) {
        const bool v4 = addr.ss_family == AF_INET;
        char text[INET6_ADDRSTRLEN + 8] = {0};
        if (inet_ntop(addr.ss_family, v4 ? static_cast<const void*>(&in4->sin_addr) : &in6->sin6_addr, text,
                      INET6_ADDRSTRLEN) == nullptr)
            return peerAddress_;
        const std::size_t hostLength = std::strlen(text);
        std::snprintf(text + hostLength, sizeof(text) - hostLength, ":%u",
                      static_cast<unsigned>(ntohs(v4 ? in4->sin_port : in6->sin6_port)));
        peerAddress_ = text;
        return peerAddress_;
    }

    char host[NI_MAXHOST] = {0};
    char port[NI_MAXSERV] = {0};
    if (getnameinfo(reinterpret_cast<sockaddr*>(&addr), len, host, sizeof(host), port, sizeof(port),
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        return peerAddress_;
    }
    peerAddress_.reserve(std::strlen(host) + 1 + std::strlen(port));
    peerAddress_ = host;
    peerAddress_ += ':';
    peerAddress_ += port;
    return peerAddress_;
}

// ---------------------------------------------------------------------
// TcpListener
// ---------------------------------------------------------------------

// accept4 of Linux: the accepted socket non-blocking and closed on exec.
static socket_t acceptConnection(socket_t listener)
{
    const socket_t client = ::accept(listener, nullptr, nullptr);
    if (client != kInvalidSocket) {
        setNonBlocking(client);
        ::fcntl(client, F_SETFD, FD_CLOEXEC);
    }
    return client;
}

struct TcpListener::Impl : EventHandler, std::enable_shared_from_this<TcpListener::Impl>
{
    bool paused = false;
    IoLoop& loop;
    socket_t fd = kInvalidSocket;
    bool added = false;
    AcceptCallback onAccept;
    // Held open so that, when the process is out of descriptors, one can be
    // freed to accept-and-close the queued connection -- otherwise a level-
    // triggered listener stays readable and the loop spins on the failure.
    int spareFd = -1;
    std::chrono::steady_clock::time_point lastFdWarning{};

    explicit Impl(IoLoop& l) : loop(l) { spareFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC); }
    ~Impl() override
    {
        if (spareFd >= 0)
            ::close(spareFd);
    }

    // Level-triggered: a burst larger than one batch is simply reported
    // again on the next wait.
    void onEvent(uint32_t) override
    {
        for (size_t accepted = 0; accepted < 64 && fd != kInvalidSocket && !paused; ++accepted) {
            socket_t client = acceptConnection(fd);
            if (client == kInvalidSocket) {
                if (errno == EINTR)
                    continue;

                if (errno == EMFILE || errno == ENFILE) {
                    shedOne();
                    continue;
                }
                if (!wouldBlock(errno)) {
                    NET_LOG_WARN("accept() failed: %s", std::strerror(errno));
                }
                return;
            }
            if (onAccept)
                onAccept(client);
        }
    }

    void shedOne()
    {
        const auto now = std::chrono::steady_clock::now();
        if (now - lastFdWarning > std::chrono::seconds(1)) {
            lastFdWarning = now;
            NET_LOG_WARN("accept(): out of file descriptors, turning connections away");
        }
        if (spareFd < 0)
            spareFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);   // a descriptor may have been freed since
        if (spareFd >= 0) {
            ::close(spareFd);
            const int client = acceptConnection(fd);
            if (client >= 0)
                ::close(client);
            spareFd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        }
        if (spareFd < 0)
            pauseAccepting();   // cannot turn anyone away: stop listening for a moment instead of spinning
    }

    void pauseAccepting()
    {
        if (paused || fd == kInvalidSocket)
            return;
        try {
            loop.addTimer(std::chrono::milliseconds(100), [self = weak_from_this()] {
                auto impl = self.lock();
                if (!impl || impl->fd == kInvalidSocket)
                    return;
                impl->loop.impl()->change(impl->fd, EVFILT_READ, EV_ADD, impl->token);
                impl->paused = false;
            });
        } catch (const std::exception&) {
            return;   // no timer slot: keep listening rather than never listen again
        }
        loop.impl()->change(fd, EVFILT_READ, EV_DELETE, 0);
        paused = true;
    }
    void onDeferred() override {}
};

TcpListener::TcpListener(IoLoop& loop, const std::string& host, uint16_t port, bool reusePort)
    : loop_(loop), impl_(std::make_shared<Impl>(loop))
{
    ListenAddress address;
    if (!resolveListenAddress(host, port, address))
        throw std::invalid_argument("invalid listen address");

    impl_->fd = ::socket(address.family, SOCK_STREAM, 0);
    if (impl_->fd == kInvalidSocket)
        throw std::system_error(errno, std::generic_category(), "socket");
    ::fcntl(impl_->fd, F_SETFD, FD_CLOEXEC);

    setReuseAddr(impl_->fd);
    if (reusePort)
        setReusePort(impl_->fd);

    if (address.family == AF_INET6) {
        const int v6Only = address.dualStack ? 0 : 1;
        setsockopt(impl_->fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6Only, sizeof(v6Only));
    }
    setNonBlocking(impl_->fd);

    if (::bind(impl_->fd, reinterpret_cast<sockaddr*>(&address.storage), address.length) != 0) {
        int error = errno;
        close();
        throw std::system_error(error, std::generic_category(), "bind");
    }
    if (::listen(impl_->fd, SOMAXCONN) != 0) {
        int error = errno;
        close();
        throw std::system_error(error, std::generic_category(), "listen");
    }
}

TcpListener::~TcpListener()
{
    close();
}

void TcpListener::asyncAccept(AcceptCallback onAccept)
{
    impl_->onAccept = std::move(onAccept);
    if (!loop_.impl()->change(impl_->fd, EVFILT_READ, EV_ADD, loop_.impl()->registerHandler(impl_.get())))
        throw std::system_error(errno, std::generic_category(), "listen registration");

    impl_->added = true;
}

void TcpListener::close()
{
    loop_.impl()->unregisterHandler(*impl_);
    if (impl_->fd == kInvalidSocket)
        return;

    if (impl_->added) {
        loop_.impl()->change(impl_->fd, EVFILT_READ, EV_DELETE, 0);
        impl_->added = false;
    }
    closeSocket(impl_->fd);
    impl_->fd = kInvalidSocket;
}

uint16_t TcpListener::localPort() const
{
    if (!impl_ || impl_->fd == kInvalidSocket)
        return 0;
    sockaddr_storage address{};
    socklen_t length = sizeof address;
    if (::getsockname(impl_->fd, reinterpret_cast<sockaddr*>(&address), &length) != 0)
        return 0;
    if (address.ss_family == AF_INET6)
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&address)->sin6_port);
    return ntohs(reinterpret_cast<const sockaddr_in*>(&address)->sin_port);
}

// ---------------------------------------------------------------- FdWatcher ---

struct FdWatcher::Impl : EventHandler
{
    IoLoop* loop = nullptr;
    int fd = -1;
    uint32_t events = 0;
    bool added = false;
    std::function<void(uint32_t)> callback;

    void onEvent(uint32_t ev) override
    {
        uint32_t out = 0;
        if (ev & kIn)
            out |= FdWatcher::Readable;
        if (ev & kOut)
            out |= FdWatcher::Writable;
        if (ev & kHup)
            out |= FdWatcher::Hangup;
        if (ev & kErr)
            out |= FdWatcher::Error;
        // The callback may destroy the watcher: what it runs and this object stay alive until it returns.
        auto keep = callback;
        if (keep)
            keep(out);
    }
    void onDeferred() override {}
};

FdWatcher::FdWatcher(IoLoop& loop, int fd) : loop_(loop), fd_(fd), impl_(std::make_shared<Impl>())
{
    impl_->loop = &loop;
    impl_->fd = fd;
}

FdWatcher::~FdWatcher()
{
    stop();
    // A callback being dispatched may be this watcher's own: keep its object until the round ends.
    loop_.impl()->graveyard.push_back(impl_);
}

void FdWatcher::start(uint32_t events, std::function<void(uint32_t)> callback)
{
    impl_->callback = std::move(callback);
    const uint64_t token = loop_.impl()->registerHandler(impl_.get());
    // One filter for each direction: add what is wanted now, delete what was wanted before and is not now.
    const struct { uint32_t bit; int16_t filter; } directions[] = {{Readable, EVFILT_READ}, {Writable, EVFILT_WRITE}};
    for (const auto& d : directions) {
        if (events & d.bit) {
            if (!loop_.impl()->change(fd_, d.filter, EV_ADD, token))
                throw std::system_error(errno, std::generic_category(), "kevent (FdWatcher)");
        } else if (impl_->added && (impl_->events & d.bit)) {
            loop_.impl()->change(fd_, d.filter, EV_DELETE, 0);
        }
    }
    impl_->added = true;
    impl_->events = events;
}

void FdWatcher::stop()
{
    if (impl_->added) {
        if (impl_->events & Readable)
            loop_.impl()->change(fd_, EVFILT_READ, EV_DELETE, 0);
        if (impl_->events & Writable)
            loop_.impl()->change(fd_, EVFILT_WRITE, EV_DELETE, 0);
        impl_->added = false;
    }
    loop_.impl()->unregisterHandler(*impl_);
}

}  // namespace net
