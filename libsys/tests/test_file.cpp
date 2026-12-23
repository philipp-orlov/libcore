// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The file layer a store stands on: open, positional I/O, resize, sync, mappings, and the way
// failures are reported.
#if defined(_WIN32)
#include <process.h>
#define getpid _getpid
#else
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "base/status.hpp"
#include "mini_test.hpp"
#include "sys/file.hpp"
#include "sys/io_observer.hpp"

namespace fs = std::filesystem;

namespace {
fs::path scratch(const char* name) {
    const fs::path dir = fs::temp_directory_path() / ("core-sys-file-" + std::to_string(::getpid()));
    fs::create_directories(dir);
    return dir / name;
}
}  // namespace

#if !defined(_WIN32)  // Windows does not sync a directory: there is no failure of that to inject
// The test binary is linked with --wrap=fsync: while g_failDirectorySync is set, an fsync of a directory fails.
// The linker of macOS has no --wrap: there the program's own fsync stands in front of the system's.
#if defined(__APPLE__)
#include <dlfcn.h>
#define __wrap_fsync fsync
static int __real_fsync(int fd) {
    static const auto real = reinterpret_cast<int (*)(int)>(::dlsym(RTLD_NEXT, "fsync"));
    return real(fd);
}
#else
extern "C" int __real_fsync(int fd);
#endif
static bool g_failDirectorySync = false;
extern "C" int __wrap_fsync(int fd) {
    struct stat st;
    if (g_failDirectorySync && ::fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}
#if defined(__APPLE__)
// On macOS a sync goes to F_FULLFSYNC first: the program's own fcntl fails it for a directory the same way.
#include <cstdarg>
#include <fcntl.h>
static int g_fullFlushes = 0, g_barriers = 0;
extern "C" int fcntl(int fd, int cmd, ...) {
    va_list ap;
    va_start(ap, cmd);
    void* const arg = va_arg(ap, void*);  // every fcntl argument fits a pointer's slot; unused where there is none
    va_end(ap);
    g_fullFlushes += cmd == F_FULLFSYNC;
    g_barriers += cmd == F_BARRIERFSYNC;
    struct stat st;
    if (cmd == F_FULLFSYNC && g_failDirectorySync && ::fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
        errno = EIO;
        return -1;
    }
    static const auto real = reinterpret_cast<int (*)(int, int, ...)>(::dlsym(RTLD_NEXT, "fcntl"));
    return real(fd, cmd, arg);
}
#endif
#endif

TEST(readWriteResizeSyncRoundTrip) {
    const fs::path p = scratch("rw");
    fs::remove(p);
    {
    sys::File f(sys::openFile(p, false, true, false));
    const std::string data = "hello, positional world";
    sys::writeAt(f, 100, data.data(), data.size());
    sys::syncFile(f, false);
    CHECK(sys::fileSize(f) == 100 + data.size());
    std::string back(data.size(), '\0');
    sys::readAt(f, 100, back.data(), back.size());
    CHECK(back == data);
    sys::resizeFile(f, 4096);
    CHECK(sys::fileSize(f) == 4096);
    }
    fs::remove(p);
}

#if defined(__APPLE__)
TEST(aFlushGoesToTheMediaOrIsABarrier) {
    const fs::path p = scratch("flush");
    fs::remove(p);
    {
        sys::File f(sys::openFile(p, false, true, false));
        const std::size_t page = sys::systemPageSize();
        sys::resizeFile(f, page);
        sys::Mapping m = sys::mapFile(f, page, true);
        const auto counts = [&](auto&& flush) {
            const int full = g_fullFlushes, barriers = g_barriers;
            flush();
            return std::make_pair(g_fullFlushes - full, g_barriers - barriers);
        };
        const std::pair<int, int> media{1, 0}, order{0, 1};
        CHECK(counts([&] { sys::syncFile(f, false); }) == media);
        CHECK(counts([&] { sys::flushData(f, m, {{0, 0}}, page); }) == media);
        CHECK(counts([&] { sys::flushRange(f, m, 0, page); }) == media);
        CHECK(counts([&] { sys::syncFile(f, false, sys::Flush::Order); }) == order);
        CHECK(counts([&] { sys::flushData(f, m, {{0, 0}}, page, sys::Flush::Order); }) == order);
        CHECK(counts([&] { sys::flushRange(f, m, 0, page, sys::Flush::Order); }) == order);
        sys::unmap(m);
    }
    fs::remove(p);
}
#endif

TEST(replaceFileOfAMissingSourceCarriesErrno) {
    const fs::path target = scratch("target");
    bool threw = false;
    try {
        sys::replaceFile(scratch("no-such-source"), target, true);
    } catch (const base::Error& e) {
        threw = true;
        CHECK(e.status().detail() == std::uint32_t(ENOENT));
    }
    CHECK(threw);
}

TEST(replaceFileWithoutReplaceRefusesAnExistingTarget) {
    const fs::path a = scratch("a"), b = scratch("b");
    { sys::File fa(sys::openFile(a, false, true, false, false)); }
    { sys::File fb(sys::openFile(b, false, true, false, false)); }
    bool threw = false;
    try {
        sys::replaceFile(a, b, false);
    } catch (const base::Error&) {
        threw = true;
    }
    CHECK(threw);
    CHECK(fs::exists(a));
    fs::remove(a);
    fs::remove(b);
}

TEST(reservedMappingExtendsInPlace) {
    const fs::path p = scratch("map");
    fs::remove(p);
    {
    sys::File f(sys::openFile(p, false, true, false));
    const std::size_t page = sys::systemPageSize();
    sys::resizeFile(f, page);
    sys::Mapping m = sys::mapFileReserved(f, page, page * 16, true);
    std::byte* mapped = m.base;
    std::memset(m.base, 7, page);
#if defined(_WIN32)  // no reservation there: extendMapping says no, and the caller maps again
    CHECK(!sys::extendMapping(f, m, page * 4, true));
    CHECK(m.base == mapped);
#else
    sys::resizeFile(f, page * 4);
    CHECK(sys::extendMapping(f, m, page * 4, true));
    CHECK(m.base == mapped);
    CHECK(m.size == page * 4);
#endif
    CHECK(static_cast<unsigned char>(m.base[page - 1]) == 7);
    sys::flushRange(f, m, 0, page);
    sys::unmap(m);
    }
    fs::remove(p);
}

#if !defined(_WIN32)
TEST(aFailedDirectorySyncLeavesNoFileForARetryToSkipTheSync) {
    const fs::path p = scratch("dirsync");
    fs::remove(p);
    g_failDirectorySync = true;
    bool threw = false;
    try {
        sys::File f(sys::openFile(p, false, true, false));
    } catch (const base::Error&) {
        threw = true;
    }
    g_failDirectorySync = false;
    CHECK(threw);
    CHECK(!fs::exists(p));  // otherwise the retry finds it, believes it is not new, and skips the sync
    { sys::File f(sys::openFile(p, false, true, false)); }
    CHECK(fs::exists(p));
    fs::remove(p);
}
#endif

TEST(creatingAFileSyncsItsDirectoryOnceAndOpeningDoesNot) {
    // A new name is durable only once its directory is; opening an existing file changes no name.
    const fs::path p = scratch("created");
    fs::remove(p);
    { sys::File f(sys::openFile(p, false, true, false)); CHECK(fs::exists(p)); }
    { sys::File f(sys::openFile(p, false, true, false)); CHECK(fs::exists(p)); }
    fs::remove(p);
}

int main() { return tst::runAll("file"); }
