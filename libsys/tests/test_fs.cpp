// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sys::fs: the calls that report errno values, in a directory of their own.
#include <fcntl.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

#include <algorithm>
#include <cerrno>
#include <filesystem>
#include <string>
#include <vector>

#include "mini_test.hpp"
#include "sys/fs.hpp"

#if !defined(F_OK)
#define F_OK 0
#endif

namespace {

std::string scratch()
{
    std::string dir;
    sys::fs::makeTempDirectory((std::filesystem::temp_directory_path() / "sys_fs_").generic_string(), dir);
    sys::fs::realPath(dir.c_str(), dir);   // (/tmp is a link on macOS)
    return dir;
}

}  // namespace

TEST(writeReadAndStat)
{
    const std::string dir = scratch();
    const std::string f = dir + "/a.txt";
    CHECK_EQ(sys::fs::writeFile(f.c_str(), "hello", 5), 0);
    CHECK_EQ(sys::fs::writeFile(f.c_str(), " world", 6, 0666, true), 0);
    std::string text;
    CHECK_EQ(sys::fs::readFile(f.c_str(), text), 0);
    CHECK_EQ(text, std::string("hello world"));
    sys::fs::Stat st;
    CHECK_EQ(sys::fs::stat(f.c_str(), st), 0);
    CHECK(st.isFile());
    CHECK_EQ(st.size, std::uint64_t(11));
    CHECK(st.mtimeNs > 0);
    CHECK_EQ(sys::fs::writeFile(f.c_str(), "x", 1, 0666, false, true), EEXIST);
    CHECK_EQ(sys::fs::readFile((dir + "/missing").c_str(), text), ENOENT);
    CHECK_EQ(sys::fs::readFile(dir.c_str(), text), EISDIR);
    CHECK_EQ(std::string(sys::fs::errorName(ENOENT)), std::string("ENOENT"));
    CHECK_EQ(sys::fs::errorText(ENOENT), std::string("no such file or directory"));
    CHECK_EQ(sys::fs::remove(dir.c_str(), true, false), 0);
}

TEST(directoriesRecursive)
{
    const std::string dir = scratch();
    std::string first;
    CHECK_EQ(sys::fs::makeDirectory((dir + "/a/b/c").c_str(), 0777, false), ENOENT);
    CHECK_EQ(sys::fs::makeDirectory((dir + "/a/b/c").c_str(), 0777, true, &first), 0);
    CHECK_EQ(first, dir + "/a");
    CHECK_EQ(sys::fs::makeDirectory((dir + "/a/b/c").c_str(), 0777, true, &first), 0);
    CHECK(first.empty());
    CHECK_EQ(sys::fs::writeFile((dir + "/a/b/f").c_str(), "1", 1), 0);
    // (Windows makes a symbolic link only in Developer Mode or for an administrator: EPERM otherwise.)
    const int linked = sys::fs::symlink("b", (dir + "/a/l").c_str());
#if defined(_WIN32)
    const bool links = linked == 0;
#else
    const bool links = true;
    CHECK_EQ(linked, 0);
#endif
    std::vector<sys::fs::DirEntry> entries;
    CHECK_EQ(sys::fs::readDirectory((dir + "/a").c_str(), entries), 0);
    std::sort(entries.begin(), entries.end(), [](auto& x, auto& y) { return x.name < y.name; });
    CHECK_EQ(entries.size(), std::size_t(links ? 2 : 1));
    CHECK(entries[0].name == "b" && entries[0].type == sys::fs::EntryType::Directory);
    std::string real;
    if (links) {
        CHECK(entries[1].name == "l" && entries[1].type == sys::fs::EntryType::Symlink);
        std::string target;
        CHECK_EQ(sys::fs::readLink((dir + "/a/l").c_str(), target), 0);
        CHECK_EQ(target, std::string("b"));
        CHECK_EQ(sys::fs::realPath((dir + "/a/l/c").c_str(), real), 0);
        CHECK_EQ(std::filesystem::path(real).generic_string(), std::filesystem::path(dir + "/a/b/c").generic_string());
    }
#if defined(_WIN32)
    // A junction needs no privilege; its target is taken from its own directory, and removing it leaves the target.
    CHECK_EQ(sys::fs::junction("a/b", (dir + "/j").c_str()), 0);
    sys::fs::Stat link;
    CHECK_EQ(sys::fs::stat((dir + "/j").c_str(), link, false), 0);
    CHECK(link.isSymlink());
    std::string pointed;
    CHECK_EQ(sys::fs::readLink((dir + "/j").c_str(), pointed), 0);
    CHECK(std::filesystem::path(pointed).is_absolute());
    CHECK_EQ(sys::fs::stat((dir + "/j/f").c_str(), link), 0);
    CHECK_EQ(sys::fs::remove((dir + "/j").c_str(), true, false), 0);
    CHECK_EQ(sys::fs::stat((dir + "/a/b/f").c_str(), link), 0);
#endif
    int fd = -1;
    CHECK_EQ(sys::fs::open((dir + "/a").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644, fd), EISDIR);
    CHECK_EQ(sys::fs::removeDirectory((dir + "/a").c_str()), ENOTEMPTY);
    CHECK_EQ(sys::fs::remove((dir + "/a").c_str(), false, false), EISDIR);
    CHECK_EQ(sys::fs::remove((dir + "/a").c_str(), true, false), 0);
    CHECK_EQ(sys::fs::remove((dir + "/a").c_str(), true, true), 0);
    CHECK_EQ(sys::fs::remove((dir + "/a").c_str(), true, false), ENOENT);
    CHECK_EQ(sys::fs::removeDirectory(dir.c_str()), 0);
}

TEST(copyRenameTimesAndDescriptors)
{
    const std::string dir = scratch();
    const std::string a = dir + "/a", b = dir + "/b", c = dir + "/c";
    std::string big(300000, 'z');
    CHECK_EQ(sys::fs::writeFile(a.c_str(), big.data(), big.size(), 0640), 0);
    CHECK_EQ(sys::fs::copyFile(a.c_str(), b.c_str(), false), 0);
    CHECK_EQ(sys::fs::copyFile(a.c_str(), b.c_str(), true), EEXIST);
    std::string copy;
    CHECK_EQ(sys::fs::readFile(b.c_str(), copy), 0);
    CHECK(copy == big);
    sys::fs::Stat st;
    sys::fs::stat(b.c_str(), st);
#if defined(_WIN32)  // Windows says read-only or not, no more
    CHECK_EQ(st.mode & 0777, std::uint64_t(0666));
#else
    CHECK_EQ(st.mode & 0777, std::uint64_t(0640));
#endif
    CHECK_EQ(sys::fs::rename(b.c_str(), c.c_str()), 0);
    CHECK_EQ(sys::fs::access(b.c_str(), F_OK), ENOENT);
    CHECK_EQ(sys::fs::setTimes(c.c_str(), 1000000000LL * 5, 1000000000LL * 7 + 123), 0);
    sys::fs::stat(c.c_str(), st);
#if defined(_WIN32)  // a FILETIME counts 100 ns
    CHECK_EQ(st.mtimeNs, 1000000000LL * 7 + 100);
#else
    CHECK_EQ(st.mtimeNs, 1000000000LL * 7 + 123);
#endif
    int fd = -1;
    CHECK_EQ(sys::fs::open(c.c_str(), O_RDWR, 0, fd), 0);
    char buf[4] = {};
    std::size_t n = 0;
    CHECK_EQ(sys::fs::write(fd, "abcd", 4, 10, n), 0);
    CHECK_EQ(sys::fs::read(fd, buf, 4, 10, n), 0);
    CHECK(n == 4 && std::string(buf, 4) == "abcd");
    CHECK_EQ(sys::fs::ftruncate(fd, 12), 0);
    CHECK_EQ(sys::fs::fstat(fd, st), 0);
    CHECK_EQ(st.size, std::uint64_t(12));
    CHECK_EQ(sys::fs::close(fd), 0);
    CHECK_EQ(sys::fs::truncate(c.c_str(), 3), 0);
    CHECK_EQ(sys::fs::remove(dir.c_str(), true, false), 0);
}

int main() { return tst::runAll("fs"); }
