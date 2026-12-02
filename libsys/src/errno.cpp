// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sys/errno.hpp"

#include <cstring>

#if defined(_WIN32)
#include <winsock2.h>
#include <windows.h>

#include <cerrno>
#endif

namespace sys {

namespace {
// GNU strerror_r returns a char*, XSI returns an int; overload on the result type.
[[maybe_unused]] const char* pick(const char* result, const char*) { return result; }
[[maybe_unused]] const char* pick(int result, const char* buffer) { return result == 0 ? buffer : "unknown error"; }
}  // namespace

std::string errnoMessage(int e) {
    char buffer[128] = {};
#if defined(_WIN32)
    if (::strerror_s(buffer, sizeof buffer, e) != 0)
        return "unknown error";
    return std::string(buffer);
#else
    return std::string(pick(::strerror_r(e, buffer, sizeof buffer), buffer));
#endif
}

std::string errnoMessage(const char* what, int e) {
    std::string s(what);
    s += ": ";
    s += errnoMessage(e);
    return s;
}

#if defined(_WIN32)
int errnoOfWin32(unsigned long code) noexcept {
    switch (code) {
        case ERROR_SUCCESS: return 0;
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_INVALID_DRIVE:
        case ERROR_INVALID_NAME:
        case ERROR_BAD_NETPATH:
        case ERROR_BAD_NET_NAME:
        case ERROR_MOD_NOT_FOUND:
        case ERROR_BAD_PATHNAME: return ENOENT;
        case ERROR_DIRECTORY: return ENOTDIR;
        case ERROR_ACCESS_DENIED:
        case ERROR_PRIVILEGE_NOT_HELD: return EPERM;
        case ERROR_NOACCESS:
        case WSAEACCES: return EACCES;
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:
        case ERROR_BUSY: return EBUSY;
        case ERROR_FILE_EXISTS:
        case ERROR_ALREADY_EXISTS: return EEXIST;
        case ERROR_DIR_NOT_EMPTY: return ENOTEMPTY;
        case ERROR_NOT_SAME_DEVICE: return EXDEV;
        case ERROR_INVALID_HANDLE:
        case WSAEBADF: return EBADF;
        case ERROR_NOT_ENOUGH_MEMORY:
        case ERROR_OUTOFMEMORY: return ENOMEM;
        case ERROR_INVALID_PARAMETER:
        case ERROR_INVALID_FLAGS:
        case ERROR_NEGATIVE_SEEK:
        case ERROR_INVALID_REPARSE_DATA:
        case ERROR_NOT_A_REPARSE_POINT:
        case WSAEINVAL: return EINVAL;
        case ERROR_BROKEN_PIPE:
        case ERROR_NO_DATA:
        case ERROR_PIPE_NOT_CONNECTED:
        case WSAESHUTDOWN: return EPIPE;
        case ERROR_DISK_FULL:
        case ERROR_HANDLE_DISK_FULL: return ENOSPC;
        case ERROR_FILENAME_EXCED_RANGE: return ENAMETOOLONG;
        case ERROR_TOO_MANY_OPEN_FILES:
        case WSAEMFILE: return EMFILE;
        case ERROR_WRITE_PROTECT: return EROFS;
        case ERROR_CANT_RESOLVE_FILENAME: return ELOOP;
        case ERROR_NOT_SUPPORTED:
        case WSAEOPNOTSUPP: return ENOTSUP;
        case ERROR_CALL_NOT_IMPLEMENTED: return ENOSYS;
        case ERROR_OPERATION_ABORTED: return ECANCELED;  // also WSA_OPERATION_ABORTED
        case ERROR_SEM_TIMEOUT:
        case WAIT_TIMEOUT:
        case WSAETIMEDOUT: return ETIMEDOUT;
        case ERROR_BAD_EXE_FORMAT:
        case ERROR_EXE_MACHINE_TYPE_MISMATCH: return ENOEXEC;
        case ERROR_INVALID_FUNCTION: return EISDIR;
        case ERROR_NOT_READY:
        case WSAEWOULDBLOCK: return EAGAIN;
        case ERROR_CONNECTION_REFUSED:
        case WSAECONNREFUSED: return ECONNREFUSED;
        case ERROR_NETNAME_DELETED:
        case WSAECONNRESET: return ECONNRESET;
        case ERROR_CONNECTION_ABORTED:
        case WSAECONNABORTED: return ECONNABORTED;
        case WSAEADDRINUSE: return EADDRINUSE;
        case WSAEADDRNOTAVAIL: return EADDRNOTAVAIL;
        case ERROR_NETWORK_UNREACHABLE:
        case WSAENETUNREACH: return ENETUNREACH;
        case ERROR_HOST_UNREACHABLE:
        case WSAEHOSTUNREACH: return EHOSTUNREACH;
        case WSAENETDOWN: return ENETDOWN;
        case WSAENOTCONN: return ENOTCONN;
        case WSAEISCONN: return EISCONN;
        case WSAEALREADY: return EALREADY;
        case WSAEINPROGRESS: return EINPROGRESS;
        case WSAENOTSOCK: return ENOTSOCK;
        case WSAEMSGSIZE: return EMSGSIZE;
        case WSAEAFNOSUPPORT: return EAFNOSUPPORT;
        case WSAEPROTONOSUPPORT: return EPROTONOSUPPORT;
        case WSAENOPROTOOPT: return ENOPROTOOPT;
        case WSAENOBUFS: return ENOBUFS;
        case WSAEINTR: return EINTR;
        case WSAEDESTADDRREQ: return EDESTADDRREQ;
        default: return EIO;
    }
}
#endif

}  // namespace sys
