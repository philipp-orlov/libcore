// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// TcpConnect on Windows: ConnectEx. The socket is not tied to the loop's port yet (it can be tied to one port, once,
// and the TcpConnection made of it does that), so the connect signals an event, and a wait on it in the system's
// thread pool hands the result to the loop (IoLoop::postCompletion).
#include "net/connect.hpp"

#include <cerrno>
#include <cstring>

#include "sys/errno.hpp"

namespace net {

namespace {

LPFN_CONNECTEX connectEx(SOCKET s)
{
    static LPFN_CONNECTEX fn = nullptr;
    if (!fn) {
        GUID guid = WSAID_CONNECTEX;
        DWORD bytes = 0;
        WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof guid, &fn, sizeof fn, &bytes, nullptr, nullptr);
    }
    return fn;
}

}  // namespace

struct TcpConnect::State : std::enable_shared_from_this<TcpConnect::State>
{
    IoLoop* loop = nullptr;
    SOCKET fd = INVALID_SOCKET;
    OVERLAPPED connect{};      ///< the ConnectEx, with its event
    Completion arrived;        ///< what the thread pool's wait posts to the loop
    HANDLE wait = nullptr;
    std::shared_ptr<State> pending;  ///< held from ConnectEx until its result has reached the loop
    std::uint64_t timer = 0;
    Done done;
    bool finished = false;

    ~State()
    {
        if (connect.hEvent)
            CloseHandle(connect.hEvent);
    }

    /// Once: hand over the socket or the error.
    void finish(int error)
    {
        if (finished)
            return;
        finished = true;
        if (timer)
            loop->cancelTimer(timer);
        timer = 0;
        const int out = error ? -1 : int(fd);
        if (error && fd != INVALID_SOCKET) {
            closesocket(fd);  // a ConnectEx still running ends, aborted, and its result is let go
        }
        if (!error)
            fd = INVALID_SOCKET;  // the caller's now
        Done d = std::move(done);
        if (d)
            d(out, error);
    }

    static void CALLBACK signaled(void* context, BOOLEAN)
    {
        auto* s = static_cast<State*>(context);
        s->loop->postCompletion(&s->arrived, 0, 0);
    }
};

TcpConnect::TcpConnect(IoLoop& loop) : loop_(loop) {}

TcpConnect::~TcpConnect() { cancel(); }

void TcpConnect::cancel()
{
    if (!state_)
        return;
    std::shared_ptr<State> s = std::move(state_);
    if (!s->finished) {
        s->finished = true;
        s->done = nullptr;
        if (s->timer)
            loop_.cancelTimer(s->timer);
        s->timer = 0;
        if (s->fd != INVALID_SOCKET)
            closesocket(s->fd);  // the pending ConnectEx ends; its completion frees the state
        s->fd = INVALID_SOCKET;
    }
}

void TcpConnect::start(const sockaddr_storage& address, socklen_t length, std::chrono::milliseconds timeout, Done done)
{
    cancel();
    auto s = std::make_shared<State>();
    s->loop = &loop_;
    s->done = std::move(done);
    state_ = s;
    std::weak_ptr<State> weak = s;
    auto later = [this, weak](int error) {
        // An answer known at once still comes on a later turn of the loop.
        loop_.post([weak, error] {
            if (auto st = weak.lock())
                st->finish(error);
        });
    };
    // A unix domain socket (Windows 10 1803 and later) has no TCP: protocol 0, and no TCP_NODELAY.
    const bool local = address.ss_family == AF_UNIX;
    s->fd = WSASocketW(address.ss_family, SOCK_STREAM, local ? 0 : IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (s->fd == INVALID_SOCKET) {
        later(sys::errnoOfWin32(WSAGetLastError()));
        return;
    }
    const BOOL one = TRUE;
    if (!local)
        setsockopt(s->fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
    // ConnectEx wants a bound socket: any address of the family, a port of the system's choice (for a unix domain
    // socket, no name).
    sockaddr_storage any{};
    any.ss_family = address.ss_family;
    const int anyLength = local ? int(sizeof(ADDRESS_FAMILY))
                          : address.ss_family == AF_INET6 ? int(sizeof(sockaddr_in6)) : int(sizeof(sockaddr_in));
    LPFN_CONNECTEX fn = connectEx(s->fd);
    if (!fn || ::bind(s->fd, reinterpret_cast<const sockaddr*>(&any), anyLength) != 0) {
        later(sys::errnoOfWin32(WSAGetLastError()));
        return;
    }
    s->connect.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    s->pending = s;
    State* raw = s.get();
    s->arrived.done = [raw](unsigned long, unsigned long) {
        // On the loop: the ConnectEx has ended (done, failed or aborted).
        std::shared_ptr<State> self = std::move(raw->pending);
        UnregisterWaitEx(raw->wait, nullptr);
        raw->wait = nullptr;
        if (raw->finished)
            return;
        DWORD bytes = 0, flags = 0;
        if (!WSAGetOverlappedResult(raw->fd, &raw->connect, &bytes, FALSE, &flags)) {
            raw->finish(sys::errnoOfWin32(WSAGetLastError()));
            return;
        }
        setsockopt(raw->fd, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0);
        raw->finish(0);
    };
    if (!RegisterWaitForSingleObject(&s->wait, s->connect.hEvent, &State::signaled, raw, INFINITE,
                                     WT_EXECUTEONLYONCE | WT_EXECUTEINWAITTHREAD)) {
        s->pending.reset();
        later(sys::errnoOfWin32(GetLastError()));
        return;
    }
    if (!fn(s->fd, reinterpret_cast<const sockaddr*>(&address), int(length), nullptr, 0, nullptr, &s->connect)) {
        const int e = WSAGetLastError();
        if (e != ERROR_IO_PENDING) {
            // No completion comes: the event is never set. Let the wait go and report now.
            UnregisterWaitEx(s->wait, INVALID_HANDLE_VALUE);
            s->wait = nullptr;
            s->pending.reset();
            later(sys::errnoOfWin32(e));
            return;
        }
    }
    if (timeout.count() > 0) {
        try {
            s->timer = loop_.addTimer(timeout, [weak] {
                if (auto st = weak.lock()) {
                    st->timer = 0;
                    st->finish(ETIMEDOUT);
                }
            });
        } catch (const std::exception&) {
            // No timer free: the system's own connect timeout applies.
        }
    }
}

}  // namespace net
