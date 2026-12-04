// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sys/fs.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#if defined(__linux__)
#include <sys/syscall.h>
#endif

#include "sys/errno.hpp"
#include "sys/vm.hpp"

namespace sys {
namespace fs {

namespace {

std::int64_t nanos(const struct timespec& t) noexcept { return std::int64_t(t.tv_sec) * 1000000000 + t.tv_nsec; }

void fill(const struct stat& st, Stat& out) noexcept
{
    out.dev = std::uint64_t(st.st_dev);
    out.ino = std::uint64_t(st.st_ino);
    out.mode = std::uint64_t(st.st_mode);
    out.nlink = std::uint64_t(st.st_nlink);
    out.uid = std::uint64_t(st.st_uid);
    out.gid = std::uint64_t(st.st_gid);
    out.rdev = std::uint64_t(st.st_rdev);
    out.size = std::uint64_t(st.st_size);
    out.blksize = std::uint64_t(st.st_blksize);
    out.blocks = std::uint64_t(st.st_blocks);
#if defined(__APPLE__)
    out.atimeNs = nanos(st.st_atimespec);
    out.mtimeNs = nanos(st.st_mtimespec);
    out.ctimeNs = nanos(st.st_ctimespec);
    out.birthtimeNs = nanos(st.st_birthtimespec);
#else
    out.atimeNs = nanos(st.st_atim);
    out.mtimeNs = nanos(st.st_mtim);
    out.ctimeNs = nanos(st.st_ctim);
    out.birthtimeNs = out.ctimeNs;  // statx would know; Node reports ctime where the system has none
#endif
}

EntryType typeOfMode(mode_t m) noexcept
{
    if (S_ISREG(m))
        return EntryType::File;
    if (S_ISDIR(m))
        return EntryType::Directory;
    if (S_ISLNK(m))
        return EntryType::Symlink;
    if (S_ISFIFO(m))
        return EntryType::Fifo;
    if (S_ISSOCK(m))
        return EntryType::Socket;
    if (S_ISCHR(m))
        return EntryType::CharDevice;
    if (S_ISBLK(m))
        return EntryType::BlockDevice;
    return EntryType::Unknown;
}

int err(int r) noexcept { return r == 0 ? 0 : errno; }

/// `remove` below a directory it opened: `dirfd` is the directory, `name` the entry in it.
int removeAt(int dirfd, const char* name, bool isDir)
{
    if (!isDir)
        return ::unlinkat(dirfd, name, 0) == 0 ? 0 : errno;
    const int fd = ::openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno;
    DIR* d = ::fdopendir(fd);
    if (!d) {
        const int e = errno;
        ::close(fd);
        return e;
    }
    int result = 0;
    while (struct dirent* ent = ::readdir(d)) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0)
            continue;
        bool childDir = false;
#if defined(DT_DIR)
        if (ent->d_type == DT_DIR) {
            childDir = true;
        } else if (ent->d_type == DT_UNKNOWN) {
#else
        {
#endif
            struct stat st;
            if (::fstatat(fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0)
                childDir = S_ISDIR(st.st_mode);
        }
        const int e = removeAt(fd, ent->d_name, childDir);
        if (e && e != ENOENT) {
            result = e;
            break;
        }
    }
    ::closedir(d);
    if (result)
        return result;
    return ::unlinkat(dirfd, name, AT_REMOVEDIR) == 0 ? 0 : errno;
}

}  // namespace

bool Stat::isFile() const noexcept { return S_ISREG(mode_t(mode)); }
bool Stat::isDirectory() const noexcept { return S_ISDIR(mode_t(mode)); }
bool Stat::isSymlink() const noexcept { return S_ISLNK(mode_t(mode)); }

int stat(const char* path, Stat& out, bool followLinks) noexcept
{
    struct stat st;
    if ((followLinks ? ::stat(path, &st) : ::lstat(path, &st)) != 0)
        return errno;
    fill(st, out);
    return 0;
}

int fstat(int fd, Stat& out) noexcept
{
    struct stat st;
    if (::fstat(fd, &st) != 0)
        return errno;
    fill(st, out);
    return 0;
}

int readDirectory(const char* path, std::vector<DirEntry>& out)
{
    DIR* d = ::opendir(path);
    if (!d)
        return errno;
    const int fd = ::dirfd(d);
    errno = 0;
    while (struct dirent* ent = ::readdir(d)) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0)
            continue;
        DirEntry e;
        e.name = ent->d_name;
#if defined(DT_DIR)
        switch (ent->d_type) {
            case DT_REG: e.type = EntryType::File; break;
            case DT_DIR: e.type = EntryType::Directory; break;
            case DT_LNK: e.type = EntryType::Symlink; break;
            case DT_FIFO: e.type = EntryType::Fifo; break;
            case DT_SOCK: e.type = EntryType::Socket; break;
            case DT_CHR: e.type = EntryType::CharDevice; break;
            case DT_BLK: e.type = EntryType::BlockDevice; break;
            default: break;
        }
#endif
        if (e.type == EntryType::Unknown) {
            struct stat st;
            if (::fstatat(fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0)
                e.type = typeOfMode(st.st_mode);
        }
        out.push_back(std::move(e));
        errno = 0;
    }
    const int e = errno;
    ::closedir(d);
    return e;
}

int makeDirectory(const char* path, unsigned mode, bool recursive, std::string* firstCreated)
{
    if (firstCreated)
        firstCreated->clear();
    if (::mkdir(path, mode_t(mode)) == 0) {
        if (firstCreated)
            *firstCreated = path;
        return 0;
    }
    int e = errno;
    if (!recursive)
        return e;
    if (e == EEXIST) {
        struct stat st;
        return ::stat(path, &st) == 0 && S_ISDIR(st.st_mode) ? 0 : EEXIST;
    }
    if (e != ENOENT)
        return e;
    // Make the parents first, from the top down.
    std::string p(path);
    while (p.size() > 1 && p.back() == '/')
        p.pop_back();
    const std::size_t slash = p.rfind('/');
    if (slash == std::string::npos || slash == 0)
        return e;
    const std::string parent = p.substr(0, slash);
    std::string madeAbove;
    e = makeDirectory(parent.c_str(), mode, true, &madeAbove);
    if (e)
        return e;
    if (::mkdir(p.c_str(), mode_t(mode)) != 0 && errno != EEXIST)
        return errno;
    if (firstCreated)
        *firstCreated = madeAbove.empty() ? p : madeAbove;
    return 0;
}

int remove(const char* path, bool recursive, bool force)
{
    struct stat st;
    if (::lstat(path, &st) != 0)
        return force && errno == ENOENT ? 0 : errno;
    if (!S_ISDIR(st.st_mode))
        return ::unlink(path) == 0 || (force && errno == ENOENT) ? 0 : errno;
    if (!recursive)
        return EISDIR;
    const int e = removeAt(AT_FDCWD, path, true);
    return force && e == ENOENT ? 0 : e;
}

int removeDirectory(const char* path) noexcept { return err(::rmdir(path)); }
int unlink(const char* path) noexcept { return err(::unlink(path)); }
int rename(const char* from, const char* to) noexcept { return err(::rename(from, to)); }
int link(const char* existing, const char* path) noexcept { return err(::link(existing, path)); }
int symlink(const char* target, const char* path) noexcept { return err(::symlink(target, path)); }

int readLink(const char* path, std::string& out)
{
    std::size_t size = 256;
    for (;;) {
        out.resize(size);
        const ssize_t n = ::readlink(path, &out[0], size);
        if (n < 0)
            return errno;
        if (std::size_t(n) < size) {
            out.resize(std::size_t(n));
            return 0;
        }
        size *= 2;
    }
}

int realPath(const char* path, std::string& out)
{
    char* resolved = ::realpath(path, nullptr);
    if (!resolved)
        return errno;
    out = resolved;
    std::free(resolved);
    return 0;
}

int chmod(const char* path, unsigned mode, bool followLinks) noexcept
{
    return err(::fchmodat(AT_FDCWD, path, mode_t(mode), followLinks ? 0 : AT_SYMLINK_NOFOLLOW));
}

int chown(const char* path, std::uint32_t uid, std::uint32_t gid, bool followLinks) noexcept
{
    return err(followLinks ? ::chown(path, uid_t(uid), gid_t(gid)) : ::lchown(path, uid_t(uid), gid_t(gid)));
}

int setTimes(const char* path, std::int64_t atimeNs, std::int64_t mtimeNs, bool followLinks) noexcept
{
    struct timespec times[2];
    times[0].tv_sec = time_t(atimeNs / 1000000000);
    times[0].tv_nsec = long(atimeNs % 1000000000);
    times[1].tv_sec = time_t(mtimeNs / 1000000000);
    times[1].tv_nsec = long(mtimeNs % 1000000000);
    for (struct timespec& t : times)
        if (t.tv_nsec < 0) {
            t.tv_nsec += 1000000000;
            --t.tv_sec;
        }
    return err(::utimensat(AT_FDCWD, path, times, followLinks ? 0 : AT_SYMLINK_NOFOLLOW));
}

int truncate(const char* path, std::uint64_t length) noexcept { return err(::truncate(path, off_t(length))); }
int access(const char* path, int mode) noexcept { return err(::access(path, mode)); }

int copyFile(const char* from, const char* to, bool exclusive)
{
    const int in = ::open(from, O_RDONLY | O_CLOEXEC);
    if (in < 0)
        return errno;
    struct stat st;
    if (::fstat(in, &st) != 0) {
        const int e = errno;
        ::close(in);
        return e;
    }
    const int out = ::open(to, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | (exclusive ? O_EXCL : 0), st.st_mode & 07777);
    if (out < 0) {
        const int e = errno;
        ::close(in);
        return e;
    }
    int result = 0;
    std::uint64_t left = std::uint64_t(st.st_size);
#if defined(__linux__) && defined(SYS_copy_file_range)
    while (left > 0) {
        const ssize_t n = ::syscall(SYS_copy_file_range, in, nullptr, out, nullptr, std::size_t(left), 0u);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            break;  // nothing done, or a file system that cannot: the loop below copies the rest
        }
        left -= std::uint64_t(n);
    }
#endif
    if (left > 0) {
        char buffer[64 * 1024];
        for (;;) {
            const ssize_t n = ::read(in, buffer, sizeof buffer);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                result = errno;
                break;
            }
            if (n == 0)
                break;
            result = writeAll(out, buffer, std::size_t(n));
            if (result)
                break;
        }
    }
    ::close(in);
    if (::close(out) != 0 && !result)
        result = errno;
    return result;
}

int makeTempDirectory(std::string_view prefix, std::string& out)
{
    std::string t(prefix);
    t += "XXXXXX";
    if (!::mkdtemp(&t[0]))
        return errno;
    out = std::move(t);
    return 0;
}

int open(const char* path, int flags, unsigned mode, int& fd) noexcept
{
    fd = ::open(path, flags | O_CLOEXEC, mode_t(mode));
    return fd < 0 ? errno : 0;
}

int close(int fd) noexcept { return err(::close(fd)); }

int read(int fd, void* buffer, std::size_t length, std::int64_t position, std::size_t& done) noexcept
{
    for (;;) {
        const ssize_t n = position < 0 ? ::read(fd, buffer, length) : ::pread(fd, buffer, length, off_t(position));
        if (n >= 0) {
            done = std::size_t(n);
            return 0;
        }
        if (errno != EINTR)
            return errno;
    }
}

int write(int fd, const void* data, std::size_t length, std::int64_t position, std::size_t& done) noexcept
{
    for (;;) {
        const ssize_t n = position < 0 ? ::write(fd, data, length) : ::pwrite(fd, data, length, off_t(position));
        if (n >= 0) {
            done = std::size_t(n);
            return 0;
        }
        if (errno != EINTR)
            return errno;
    }
}

int writeAll(int fd, const void* data, std::size_t length) noexcept
{
    const char* p = static_cast<const char*>(data);
    while (length > 0) {
        const ssize_t n = ::write(fd, p, length);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN) {
                // A descriptor another process made non-blocking (a shared terminal): wait for room.
                fd_set set;
                FD_ZERO(&set);
                FD_SET(fd, &set);
                ::select(fd + 1, nullptr, &set, nullptr, nullptr);
                continue;
            }
            return errno;
        }
        p += n;
        length -= std::size_t(n);
    }
    return 0;
}

int fsync(int fd, bool dataOnly) noexcept
{
#if defined(__linux__)
    return err(dataOnly ? ::fdatasync(fd) : ::fsync(fd));
#else
    (void)dataOnly;
    return err(::fsync(fd));
#endif
}

int ftruncate(int fd, std::uint64_t length) noexcept { return err(::ftruncate(fd, off_t(length))); }

namespace {

/// Room in `out` for `total` bytes. A large buffer that is then filled as a whole asks for huge pages before its first
/// write: one page fault for each 2 MiB, not for each 4 KiB. The pages are the buffer's own mapping when the
/// allocator gives a block this large one, and go back with it.
void reserveLarge(std::string& out, std::size_t total)
{
    if (total < (std::size_t(2) << 20) || out.capacity() >= total)
        return;
    out.reserve(total);
    const std::size_t page = sys::pageSize();
    const auto begin = (reinterpret_cast<std::uintptr_t>(out.data()) + page - 1) & ~(std::uintptr_t(page) - 1);
    const auto end = (reinterpret_cast<std::uintptr_t>(out.data()) + out.capacity()) & ~(std::uintptr_t(page) - 1);
    if (end > begin)
        sys::vmAdviseHuge(reinterpret_cast<void*>(begin), end - begin);
}

}  // namespace

int readFile(const char* path, std::string& out)
{
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno;
    struct stat st;
    std::size_t want = 0;
    if (::fstat(fd, &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            ::close(fd);
            return EISDIR;
        }
        if (S_ISREG(st.st_mode))
            want = std::size_t(st.st_size);
    }
    const std::size_t base = out.size();
    // The size the file says, and one more byte to see the end without a second call; a file that is not regular (or
    // grew) is read on in steps.
    std::size_t capacity = want + 1 > 4096 ? want + 1 : 4096;
    reserveLarge(out, base + capacity);
    out.resize(base + capacity);
    std::size_t have = 0;
    int result = 0;
    for (;;) {
        if (have == capacity) {
            capacity *= 2;
            out.resize(base + capacity);
        }
        const ssize_t n = ::read(fd, &out[base + have], capacity - have);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            result = errno;
            break;
        }
        if (n == 0)
            break;
        have += std::size_t(n);
    }
    ::close(fd);
    out.resize(base + have);
    return result;
}

int writeFile(const char* path, const void* data, std::size_t length, unsigned mode, bool append, bool exclusive) noexcept
{
    const int flags = O_WRONLY | O_CREAT | O_CLOEXEC | (append ? O_APPEND : O_TRUNC) | (exclusive ? O_EXCL : 0);
    const int fd = ::open(path, flags, mode_t(mode));
    if (fd < 0)
        return errno;
    int result = writeAll(fd, data, length);
    if (::close(fd) != 0 && !result)
        result = errno;
    return result;
}

const char* errorName(int error) noexcept
{
    switch (error) {
#define E(x) \
    case x: return #x;
        E(EPERM) E(ENOENT) E(ESRCH) E(EINTR) E(EIO) E(ENXIO) E(E2BIG) E(ENOEXEC) E(EBADF) E(ECHILD) E(EAGAIN) E(ENOMEM)
        E(EACCES) E(EFAULT) E(EBUSY) E(EEXIST) E(EXDEV) E(ENODEV) E(ENOTDIR) E(EISDIR) E(EINVAL) E(ENFILE) E(EMFILE)
        E(ENOTTY) E(ETXTBSY) E(EFBIG) E(ENOSPC) E(ESPIPE) E(EROFS) E(EMLINK) E(EPIPE) E(EDOM) E(ERANGE) E(EDEADLK)
        E(ENAMETOOLONG) E(ENOLCK) E(ENOSYS) E(ENOTEMPTY) E(ELOOP) E(ENOTSUP) E(EADDRINUSE) E(EADDRNOTAVAIL)
        E(ENETDOWN) E(ENETUNREACH) E(ECONNABORTED) E(ECONNRESET) E(ENOBUFS) E(EISCONN) E(ENOTCONN) E(ETIMEDOUT)
        E(ECONNREFUSED) E(EHOSTUNREACH) E(EALREADY) E(EINPROGRESS) E(ENOTSOCK) E(EDESTADDRREQ) E(EMSGSIZE)
        E(EPROTOTYPE) E(ENOPROTOOPT) E(EPROTONOSUPPORT) E(EAFNOSUPPORT) E(ECANCELED) E(EOVERFLOW) E(EILSEQ)
#undef E
#define E(x) \
    case x: return #x;
#ifdef EBADMSG
        E(EBADMSG)
#endif
#ifdef EDQUOT
        E(EDQUOT)
#endif
#ifdef EIDRM
        E(EIDRM)
#endif
#ifdef EMULTIHOP
        E(EMULTIHOP)
#endif
#ifdef ENETRESET
        E(ENETRESET)
#endif
#ifdef ENODATA
        E(ENODATA)
#endif
#ifdef ENOLINK
        E(ENOLINK)
#endif
#ifdef ENOMSG
        E(ENOMSG)
#endif
#ifdef ENOSR
        E(ENOSR)
#endif
#ifdef ENOSTR
        E(ENOSTR)
#endif
#ifdef EPROTO
        E(EPROTO)
#endif
#ifdef ESTALE
        E(ESTALE)
#endif
#ifdef ETIME
        E(ETIME)
#endif
#undef E
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
        case EOPNOTSUPP: return "EOPNOTSUPP";
#endif
        default: return "UNKNOWN";
    }
}

std::string errorText(int error)
{
    std::string text = errnoMessage(error);
    if (!text.empty())
        text[0] = char(std::tolower(static_cast<unsigned char>(text[0])));
    return text;
}

}  // namespace fs
}  // namespace sys
