// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// File system calls that report an errno value instead of throwing: what a runtime that hands each error code to a
// program (Node's `fs`, say) wants. Each returns 0 on success, else the errno value. POSIX, and Windows
// (fs_windows.cpp: descriptors of the C runtime over Win32 handles, as libuv has them).
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace sys {
namespace fs {

struct Stat
{
    std::uint64_t dev = 0, ino = 0, mode = 0, nlink = 0, uid = 0, gid = 0, rdev = 0;
    std::uint64_t size = 0, blksize = 0, blocks = 0;
    std::int64_t atimeNs = 0, mtimeNs = 0, ctimeNs = 0, birthtimeNs = 0;  ///< since the epoch
    bool isFile() const noexcept;
    bool isDirectory() const noexcept;
    bool isSymlink() const noexcept;
};

enum class EntryType : std::uint8_t
{
    Unknown,
    File,
    Directory,
    Symlink,
    Fifo,
    Socket,
    CharDevice,
    BlockDevice,
};

struct DirEntry
{
    std::string name;
    EntryType type = EntryType::Unknown;
};

/// `path` must be NUL-terminated: the calls take `const char*` so a caller with a C string pays no copy.
int stat(const char* path, Stat& out, bool followLinks = true) noexcept;
int fstat(int fd, Stat& out) noexcept;
/// The entries of a directory, without "." and "..", in the order the system gives. A type the directory does not
/// record is asked of the file (`lstat`).
int readDirectory(const char* path, std::vector<DirEntry>& out);
/// `mkdir`, or `mkdir -p` with `recursive` (no error when the directory exists); `firstCreated` gets the topmost
/// directory made, empty when none was.
int makeDirectory(const char* path, unsigned mode, bool recursive, std::string* firstCreated = nullptr);
/// `rm`: a file, a symbolic link, or with `recursive` a directory and all it holds. `force`: a missing path is no error.
int remove(const char* path, bool recursive, bool force);
int removeDirectory(const char* path) noexcept;
int unlink(const char* path) noexcept;
int rename(const char* from, const char* to) noexcept;
int link(const char* existing, const char* path) noexcept;
int symlink(const char* target, const char* path) noexcept;
#if defined(_WIN32)
/// A junction: a link to a directory that needs no privilege (a symbolic link does). A relative `target` is taken from
/// the link's own directory, and the junction holds the absolute path.
int junction(const char* target, const char* path) noexcept;
#endif
int readLink(const char* path, std::string& out);
int realPath(const char* path, std::string& out);
int chmod(const char* path, unsigned mode, bool followLinks = true) noexcept;
int chown(const char* path, std::uint32_t uid, std::uint32_t gid, bool followLinks = true) noexcept;
/// Times in nanoseconds since the epoch.
int setTimes(const char* path, std::int64_t atimeNs, std::int64_t mtimeNs, bool followLinks = true) noexcept;
int truncate(const char* path, std::uint64_t length) noexcept;
/// `access(2)`: `mode` is a mask of R_OK, W_OK, X_OK, or F_OK.
int access(const char* path, int mode) noexcept;
/// A copy of a file's bytes and mode, in the kernel where it can (`copy_file_range`). `exclusive`: fail with EEXIST when
/// `to` exists.
int copyFile(const char* from, const char* to, bool exclusive);
/// `mkdtemp(prefix + "XXXXXX")`: the directory made.
int makeTempDirectory(std::string_view prefix, std::string& out);

// ---- descriptors ----
int open(const char* path, int flags, unsigned mode, int& fd) noexcept;
int close(int fd) noexcept;
/// At most `length` bytes; `position` < 0 reads at the descriptor's offset. `done` gets the count (0 at the end).
int read(int fd, void* buffer, std::size_t length, std::int64_t position, std::size_t& done) noexcept;
int write(int fd, const void* data, std::size_t length, std::int64_t position, std::size_t& done) noexcept;
/// All of `data`, through short writes and EINTR.
int writeAll(int fd, const void* data, std::size_t length) noexcept;
int fsync(int fd, bool dataOnly) noexcept;
int ftruncate(int fd, std::uint64_t length) noexcept;

// ---- whole files ----
/// The bytes of a file, appended to `out`.
int readFile(const char* path, std::string& out);
/// Write `data` to `path`: `O_CREAT | O_TRUNC`, or `O_APPEND` with `append`, or also `O_EXCL` with `exclusive`.
int writeFile(const char* path, const void* data, std::size_t length, unsigned mode = 0666, bool append = false,
              bool exclusive = false) noexcept;

/// "ENOENT" for ENOENT, and so on; "UNKNOWN" for a value it does not know.
const char* errorName(int error) noexcept;
/// What the system says of the error ("no such file or directory"), in lower case as Node words it.
std::string errorText(int error);

}  // namespace fs
}  // namespace sys
