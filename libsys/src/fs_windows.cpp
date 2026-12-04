// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sys::fs on Windows, as libuv does it for Node: a descriptor is a C runtime descriptor over a Win32 handle, paths are
// UTF-8 (UTF-16 to the system), modes are what Windows can say (read-only or not), and errors are errno values.
#include "sys/fs.hpp"

#include <winsock2.h>
#include <windows.h>
#include <winioctl.h>
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>

#include <cerrno>
#include <cstring>
#include <random>

#include "sys/errno.hpp"

namespace sys {
namespace fs {

namespace {

constexpr std::uint64_t kTypeMask = 0170000, kFile = 0100000, kDirectory = 0040000, kSymlink = 0120000, kFifo = 0010000,
                        kChar = 0020000, kSocket = 0140000;
/// The open flag Node gives O_SYNC on Windows (UV_FS_O_SYNC).
constexpr int kSync = 0x08000000;

int lastError() noexcept { return errnoOfWin32(::GetLastError()); }

std::wstring wide(const char* utf8)
{
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, utf8, -1, nullptr, 0);
    std::wstring out(std::size_t(n > 0 ? n - 1 : 0), L'\0');
    if (n > 1)
        ::MultiByteToWideChar(CP_UTF8, 0, utf8, -1, out.data(), n);
    return out;
}

std::string utf8(const wchar_t* text, std::size_t length)
{
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, text, int(length), nullptr, 0, nullptr, nullptr);
    std::string out(std::size_t(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, text, int(length), out.data(), n, nullptr, nullptr);
    return out;
}

HANDLE handleOf(int fd) noexcept { return HANDLE(::_get_osfhandle(fd)); }

std::int64_t nanos(const FILETIME& t) noexcept
{
    const std::int64_t ticks = std::int64_t((std::uint64_t(t.dwHighDateTime) << 32) | t.dwLowDateTime);
    return (ticks - 116444736000000000LL) * 100;  // 100 ns ticks since 1601
}
std::int64_t nanos(const LARGE_INTEGER& t) noexcept { return (t.QuadPart - 116444736000000000LL) * 100; }

FILETIME fileTime(std::int64_t ns) noexcept
{
    const std::uint64_t ticks = std::uint64_t(ns / 100 + 116444736000000000LL);
    return FILETIME{DWORD(ticks), DWORD(ticks >> 32)};
}

/// A read-only file has no write bits; a directory also has the execute bits (as libuv).
std::uint64_t modeOf(DWORD attributes, std::uint64_t type) noexcept
{
    std::uint64_t mode = type | ((attributes & FILE_ATTRIBUTE_READONLY) ? 0444 : 0666);
    if (type == kDirectory || type == kSymlink)
        mode |= 0111;
    return mode;
}

/// Whether a reparse point is a link (a symbolic link or a junction), not some other kind of reparse point.
bool isLinkTag(DWORD tag) noexcept { return tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT; }

int statHandle(HANDLE h, Stat& out, bool asLink) noexcept
{
    switch (::GetFileType(h)) {
        case FILE_TYPE_CHAR:
            out = Stat{};
            out.mode = kChar | 0666;
            return 0;
        case FILE_TYPE_PIPE:
            out = Stat{};
            out.mode = kFifo | 0666;
            return 0;
        default: break;
    }
    BY_HANDLE_FILE_INFORMATION info;
    FILE_BASIC_INFO basic;
    if (!::GetFileInformationByHandle(h, &info) || !::GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof basic))
        return lastError();
    out = Stat{};
    out.dev = info.dwVolumeSerialNumber;
    out.ino = (std::uint64_t(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
    out.nlink = info.nNumberOfLinks;
    out.size = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    std::uint64_t type = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? kDirectory : kFile;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        FILE_ATTRIBUTE_TAG_INFO tag;
        if (::GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof tag)) {
            if (tag.ReparseTag == IO_REPARSE_TAG_AF_UNIX) {
                type = kSocket;  // a unix domain socket's file
            } else if (asLink && isLinkTag(tag.ReparseTag)) {
                type = kSymlink;
                out.size = 0;
            }
        }
    }
    out.mode = modeOf(info.dwFileAttributes, type);
    out.blksize = 4096;
    out.blocks = (out.size + 511) / 512;
    out.atimeNs = nanos(basic.LastAccessTime);
    out.mtimeNs = nanos(basic.LastWriteTime);
    out.ctimeNs = nanos(basic.ChangeTime);
    out.birthtimeNs = nanos(basic.CreationTime);
    return 0;
}

/// A handle for asking about a path (and setting its times), the link itself or what it leads to.
HANDLE openForInfo(const std::wstring& path, DWORD access, bool followLinks) noexcept
{
    return ::CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                         OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | (followLinks ? 0 : FILE_FLAG_OPEN_REPARSE_POINT), nullptr);
}

struct Handle
{
    HANDLE h;
    ~Handle()
    {
        if (h != INVALID_HANDLE_VALUE)
            ::CloseHandle(h);
    }
};

/// `\` for `/`: what the system's link targets and directory searches need.
std::wstring backslashes(std::wstring p)
{
    for (wchar_t& c : p)
        if (c == L'/')
            c = L'\\';
    return p;
}

bool isSeparator(wchar_t c) noexcept { return c == L'/' || c == L'\\'; }

int removeTree(const std::wstring& path)
{
    WIN32_FIND_DATAW data;
    const HANDLE find = ::FindFirstFileExW((path + L"\\*").c_str(), FindExInfoBasic, &data, FindExSearchNameMatch, nullptr,
                                           FIND_FIRST_EX_LARGE_FETCH);
    if (find == INVALID_HANDLE_VALUE) {
        const DWORD e = ::GetLastError();
        if (e != ERROR_FILE_NOT_FOUND)
            return errnoOfWin32(e);
    } else {
        int result = 0;
        do {
            const wchar_t* n = data.cFileName;
            if ((n[0] == L'.' && n[1] == 0) || (n[0] == L'.' && n[1] == L'.' && n[2] == 0))
                continue;
            const std::wstring child = path + L"\\" + n;
            const DWORD a = data.dwFileAttributes;
            if (a & FILE_ATTRIBUTE_READONLY)
                ::SetFileAttributesW(child.c_str(), a & ~DWORD(FILE_ATTRIBUTE_READONLY));
            int e = 0;
            if ((a & FILE_ATTRIBUTE_DIRECTORY) && !(a & FILE_ATTRIBUTE_REPARSE_POINT))
                e = removeTree(child);
            else if (a & FILE_ATTRIBUTE_DIRECTORY)
                e = ::RemoveDirectoryW(child.c_str()) ? 0 : lastError();  // a link to a directory: the link only
            else
                e = ::DeleteFileW(child.c_str()) ? 0 : lastError();
            if (e && e != ENOENT) {
                result = e;
                break;
            }
        } while (::FindNextFileW(find, &data));
        ::FindClose(find);
        if (result)
            return result;
    }
    return ::RemoveDirectoryW(path.c_str()) ? 0 : lastError();
}

/// The target of a link from its reparse data: a symbolic link's or a junction's.
int readReparse(HANDLE h, std::string& out)
{
    // REPARSE_DATA_BUFFER is in the driver kit's headers: its two link forms, as they are laid out.
    struct Reparse
    {
        ULONG tag;
        USHORT dataLength, reserved;
        USHORT substituteOffset, substituteLength, printOffset, printLength;
        // A symbolic link has ULONG flags here before the path buffer; a junction has the path buffer at once.
    };
    alignas(8) unsigned char buffer[MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    DWORD got = 0;
    if (!::DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, nullptr, 0, buffer, sizeof buffer, &got, nullptr))
        return lastError();
    const auto* r = reinterpret_cast<const Reparse*>(buffer);
    const unsigned char* paths;
    if (r->tag == IO_REPARSE_TAG_SYMLINK)
        paths = buffer + sizeof(Reparse) + sizeof(ULONG);
    else if (r->tag == IO_REPARSE_TAG_MOUNT_POINT)
        paths = buffer + sizeof(Reparse);
    else
        return EINVAL;
    // The print name when there is one (what the link was made with), else the substitute name without its \??\.
    const wchar_t* text;
    std::size_t length;
    if (r->printLength) {
        text = reinterpret_cast<const wchar_t*>(paths + r->printOffset);
        length = r->printLength / sizeof(wchar_t);
    } else {
        text = reinterpret_cast<const wchar_t*>(paths + r->substituteOffset);
        length = r->substituteLength / sizeof(wchar_t);
        if (length >= 4 && std::wcsncmp(text, L"\\??\\", 4) == 0) {
            text += 4;
            length -= 4;
        }
    }
    out = utf8(text, length);
    return 0;
}

}  // namespace

bool Stat::isFile() const noexcept { return (mode & kTypeMask) == kFile; }
bool Stat::isDirectory() const noexcept { return (mode & kTypeMask) == kDirectory; }
bool Stat::isSymlink() const noexcept { return (mode & kTypeMask) == kSymlink; }

int stat(const char* path, Stat& out, bool followLinks) noexcept
{
    const std::wstring w = wide(path);
    Handle f{openForInfo(w, FILE_READ_ATTRIBUTES, followLinks)};
    // A unix domain socket's file is a reparse point that cannot be followed: it is asked about as it is, as libuv does.
    if (f.h == INVALID_HANDLE_VALUE && followLinks && ::GetLastError() == ERROR_CANT_ACCESS_FILE)
        f.h = openForInfo(w, FILE_READ_ATTRIBUTES, false);
    if (f.h == INVALID_HANDLE_VALUE)
        return lastError();
    return statHandle(f.h, out, !followLinks);
}

int fstat(int fd, Stat& out) noexcept
{
    const HANDLE h = handleOf(fd);
    if (h == INVALID_HANDLE_VALUE)
        return EBADF;
    return statHandle(h, out, false);
}

int readDirectory(const char* path, std::vector<DirEntry>& out)
{
    std::wstring pattern = wide(path);
    if (!pattern.empty() && !isSeparator(pattern.back()))
        pattern += L'\\';
    pattern += L'*';
    WIN32_FIND_DATAW data;
    const HANDLE find = ::FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &data, FindExSearchNameMatch, nullptr,
                                           FIND_FIRST_EX_LARGE_FETCH);
    if (find == INVALID_HANDLE_VALUE) {
        const DWORD e = ::GetLastError();
        if (e == ERROR_FILE_NOT_FOUND)
            return 0;  // an empty directory (a drive root has no "." to find)
        return errnoOfWin32(e);
    }
    do {
        const wchar_t* n = data.cFileName;
        if ((n[0] == L'.' && n[1] == 0) || (n[0] == L'.' && n[1] == L'.' && n[2] == 0))
            continue;
        DirEntry e;
        e.name = utf8(n, std::wcslen(n));
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && isLinkTag(data.dwReserved0))
            e.type = EntryType::Symlink;
        else if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            e.type = EntryType::Directory;
        else
            e.type = EntryType::File;
        out.push_back(std::move(e));
    } while (::FindNextFileW(find, &data));
    const DWORD e = ::GetLastError();
    ::FindClose(find);
    return e == ERROR_NO_MORE_FILES ? 0 : errnoOfWin32(e);
}

int makeDirectory(const char* path, unsigned mode, bool recursive, std::string* firstCreated)
{
    (void)mode;
    if (firstCreated)
        firstCreated->clear();
    const std::wstring w = wide(path);
    if (::CreateDirectoryW(w.c_str(), nullptr)) {
        if (firstCreated)
            *firstCreated = path;
        return 0;
    }
    int e = lastError();
    if (!recursive)
        return e;
    if (e == EEXIST) {
        const DWORD a = ::GetFileAttributesW(w.c_str());
        return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) ? 0 : EEXIST;
    }
    if (e != ENOENT)
        return e;
    // Make the parents first, from the top down. A drive's root ("C:\") is never made.
    std::string p(path);
    while (p.size() > 1 && (p.back() == '/' || p.back() == '\\'))
        p.pop_back();
    const std::size_t slash = p.find_last_of("/\\");
    if (slash == std::string::npos || slash == 0 || (slash == 2 && p[1] == ':'))
        return e;
    const std::string parent = p.substr(0, slash);
    std::string madeAbove;
    e = makeDirectory(parent.c_str(), mode, true, &madeAbove);
    if (e)
        return e;
    if (!::CreateDirectoryW(wide(p.c_str()).c_str(), nullptr) && ::GetLastError() != ERROR_ALREADY_EXISTS)
        return lastError();
    if (firstCreated)
        *firstCreated = madeAbove.empty() ? p : madeAbove;
    return 0;
}

int remove(const char* path, bool recursive, bool force)
{
    const std::wstring w = wide(path);
    const DWORD a = ::GetFileAttributesW(w.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) {
        const int e = lastError();
        return force && e == ENOENT ? 0 : e;
    }
    if (a & FILE_ATTRIBUTE_REPARSE_POINT) {  // a link: the link itself
        const bool ok = (a & FILE_ATTRIBUTE_DIRECTORY) ? ::RemoveDirectoryW(w.c_str()) : ::DeleteFileW(w.c_str());
        return ok ? 0 : lastError();
    }
    if (!(a & FILE_ATTRIBUTE_DIRECTORY)) {
        if (::DeleteFileW(w.c_str()))
            return 0;
        int e = lastError();
        if (e == EPERM && (a & FILE_ATTRIBUTE_READONLY) && ::SetFileAttributesW(w.c_str(), a & ~DWORD(FILE_ATTRIBUTE_READONLY)))
            e = ::DeleteFileW(w.c_str()) ? 0 : lastError();
        return force && e == ENOENT ? 0 : e;
    }
    if (!recursive)
        return EISDIR;
    const int e = removeTree(backslashes(w));
    return force && e == ENOENT ? 0 : e;
}

int removeDirectory(const char* path) noexcept { return ::RemoveDirectoryW(wide(path).c_str()) ? 0 : lastError(); }

int unlink(const char* path) noexcept
{
    const std::wstring w = wide(path);
    const DWORD a = ::GetFileAttributesW(w.c_str());
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) {
        // A link to a directory goes as a directory does; a directory itself cannot be unlinked.
        if (!(a & FILE_ATTRIBUTE_REPARSE_POINT))
            return EPERM;
        return ::RemoveDirectoryW(w.c_str()) ? 0 : lastError();
    }
    if (::DeleteFileW(w.c_str()))
        return 0;
    // A read-only file: Node's unlink removes it on Windows too.
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_READONLY) &&
        ::SetFileAttributesW(w.c_str(), a & ~DWORD(FILE_ATTRIBUTE_READONLY)) && ::DeleteFileW(w.c_str()))
        return 0;
    return lastError();
}

int rename(const char* from, const char* to) noexcept
{
    return ::MoveFileExW(wide(from).c_str(), wide(to).c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)
               ? 0
               : lastError();
}

int link(const char* existing, const char* path) noexcept
{
    return ::CreateHardLinkW(wide(path).c_str(), wide(existing).c_str(), nullptr) ? 0 : lastError();
}

int symlink(const char* target, const char* path) noexcept
{
    // A link to a directory is made as one: its target is asked for relative to the link's own directory.
    const std::wstring t = backslashes(wide(target)), p = wide(path);
    std::wstring resolved = t;
    const bool absolute = (t.size() > 1 && t[1] == L':') || (!t.empty() && isSeparator(t[0]));
    if (!absolute) {
        const std::size_t slash = p.find_last_of(L"/\\");
        if (slash != std::wstring::npos)
            resolved = p.substr(0, slash + 1) + t;
    }
    const DWORD a = ::GetFileAttributesW(resolved.c_str());
    DWORD flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY))
        flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
    return ::CreateSymbolicLinkW(p.c_str(), t.c_str(), flags) ? 0 : lastError();
}

int junction(const char* target, const char* path) noexcept
{
    const std::wstring t = backslashes(wide(target)), p = wide(path);
    std::wstring resolved = t;
    if (!(t.size() > 1 && t[1] == L':') && !(!t.empty() && isSeparator(t[0]))) {
        const std::size_t slash = p.find_last_of(L"/\\");
        if (slash != std::wstring::npos)
            resolved = p.substr(0, slash + 1) + t;
    }
    std::wstring full(32768, L'\0');
    full.resize(::GetFullPathNameW(resolved.c_str(), DWORD(full.size()), full.data(), nullptr));
    if (full.empty())
        return lastError();
    // A mount point's reparse data: the tag, the length, the two names' offsets and lengths in bytes, then the names,
    // the one the system follows (\??\C:\...) and the one it shows, each ended by a NUL.
    const std::wstring substitute = L"\\??\\" + full;
    const std::size_t substituteBytes = substitute.size() * 2, printBytes = full.size() * 2;
    const std::size_t dataBytes = 8 + substituteBytes + 2 + printBytes + 2;
    if (8 + dataBytes > MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
        return ENAMETOOLONG;
    std::wstring data{wchar_t(IO_REPARSE_TAG_MOUNT_POINT & 0xFFFF), wchar_t(IO_REPARSE_TAG_MOUNT_POINT >> 16),
                      wchar_t(dataBytes), 0, 0, wchar_t(substituteBytes), wchar_t(substituteBytes + 2), wchar_t(printBytes)};
    data.append(substitute).push_back(L'\0');
    data.append(full).push_back(L'\0');
    if (!::CreateDirectoryW(p.c_str(), nullptr))
        return lastError();
    int e = 0;
    {
        Handle f{::CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
        DWORD got = 0;
        if (f.h == INVALID_HANDLE_VALUE ||
            !::DeviceIoControl(f.h, FSCTL_SET_REPARSE_POINT, data.data(), DWORD(data.size() * 2), nullptr, 0, &got, nullptr))
            e = lastError();
    }
    if (e)
        ::RemoveDirectoryW(p.c_str());
    return e;
}

int readLink(const char* path, std::string& out)
{
    Handle f{openForInfo(wide(path), 0, false)};
    if (f.h == INVALID_HANDLE_VALUE)
        return lastError();
    return readReparse(f.h, out);
}

int realPath(const char* path, std::string& out)
{
    Handle f{openForInfo(wide(path), 0, true)};
    if (f.h == INVALID_HANDLE_VALUE)
        return lastError();
    std::wstring name(MAX_PATH, L'\0');
    for (;;) {
        const DWORD n = ::GetFinalPathNameByHandleW(f.h, name.data(), DWORD(name.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (n == 0)
            return lastError();
        if (n < name.size()) {
            name.resize(n);
            break;
        }
        name.resize(n);
    }
    // Without the \\?\ the system puts before it: C:\x, and \\server\share\x for \\?\UNC\server\share\x.
    if (name.compare(0, 8, L"\\\\?\\UNC\\") == 0)
        name = L"\\\\" + name.substr(8);
    else if (name.compare(0, 4, L"\\\\?\\") == 0)
        name = name.substr(4);
    out = utf8(name.data(), name.size());
    return 0;
}

int chmod(const char* path, unsigned mode, bool followLinks) noexcept
{
    (void)followLinks;
    const std::wstring w = wide(path);
    const DWORD a = ::GetFileAttributesW(w.c_str());
    if (a == INVALID_FILE_ATTRIBUTES)
        return lastError();
    // Only the owner's write bit means anything here: without it the file is read-only.
    const DWORD want = (mode & 0200) ? (a & ~DWORD(FILE_ATTRIBUTE_READONLY)) : (a | FILE_ATTRIBUTE_READONLY);
    if (want == a)
        return 0;
    return ::SetFileAttributesW(w.c_str(), want) ? 0 : lastError();
}

int chown(const char*, std::uint32_t, std::uint32_t, bool) noexcept { return 0; }  // as Node on Windows: nothing

int setTimes(const char* path, std::int64_t atimeNs, std::int64_t mtimeNs, bool followLinks) noexcept
{
    Handle f{openForInfo(wide(path), FILE_WRITE_ATTRIBUTES, followLinks)};
    if (f.h == INVALID_HANDLE_VALUE)
        return lastError();
    const FILETIME at = fileTime(atimeNs), mt = fileTime(mtimeNs);
    return ::SetFileTime(f.h, nullptr, &at, &mt) ? 0 : lastError();
}

int truncate(const char* path, std::uint64_t length) noexcept
{
    Handle f{::CreateFileW(wide(path).c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (f.h == INVALID_HANDLE_VALUE)
        return lastError();
    FILE_END_OF_FILE_INFO end;
    end.EndOfFile.QuadPart = LONGLONG(length);
    return ::SetFileInformationByHandle(f.h, FileEndOfFileInfo, &end, sizeof end) ? 0 : lastError();
}

int access(const char* path, int mode) noexcept
{
    const DWORD a = ::GetFileAttributesW(wide(path).c_str());
    if (a == INVALID_FILE_ATTRIBUTES)
        return lastError();
    // A read-only file cannot be written; a directory always can (as libuv).
    if ((mode & 2) && (a & FILE_ATTRIBUTE_READONLY) && !(a & FILE_ATTRIBUTE_DIRECTORY))
        return EPERM;
    return 0;
}

int copyFile(const char* from, const char* to, bool exclusive)
{
    return ::CopyFileW(wide(from).c_str(), wide(to).c_str(), exclusive ? TRUE : FALSE) ? 0 : lastError();
}

int makeTempDirectory(std::string_view prefix, std::string& out)
{
    static const char kChars[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    std::random_device seed;
    std::mt19937_64 random(seed());
    for (int attempt = 0; attempt < 100; ++attempt) {
        std::string t(prefix);
        for (int k = 0; k < 6; ++k)
            t += kChars[random() % (sizeof kChars - 1)];
        if (::CreateDirectoryW(wide(t.c_str()).c_str(), nullptr)) {
            out = std::move(t);
            return 0;
        }
        if (::GetLastError() != ERROR_ALREADY_EXISTS)
            return lastError();
    }
    return EEXIST;
}

int open(const char* path, int flags, unsigned mode, int& fd) noexcept
{
    fd = -1;
    // The specific rights, not GENERIC_*: appending takes FILE_WRITE_DATA away from them.
    DWORD access;
    switch (flags & (_O_RDONLY | _O_WRONLY | _O_RDWR)) {
        case _O_WRONLY: access = FILE_GENERIC_WRITE; break;
        case _O_RDWR: access = FILE_GENERIC_READ | FILE_GENERIC_WRITE; break;
        default: access = FILE_GENERIC_READ; break;
    }
    // Appending: each write at the end, by the system (FILE_APPEND_DATA without FILE_WRITE_DATA).
    if (flags & _O_APPEND) {
        access &= ~DWORD(FILE_WRITE_DATA);
        access |= FILE_APPEND_DATA;
    }
    DWORD disposition;
    switch (flags & (_O_CREAT | _O_EXCL | _O_TRUNC)) {
        case _O_CREAT | _O_EXCL:
        case _O_CREAT | _O_EXCL | _O_TRUNC: disposition = CREATE_NEW; break;
        case _O_CREAT | _O_TRUNC: disposition = CREATE_ALWAYS; break;
        case _O_CREAT: disposition = OPEN_ALWAYS; break;
        case _O_TRUNC:
        case _O_TRUNC | _O_EXCL: disposition = TRUNCATE_EXISTING; break;
        default: disposition = OPEN_EXISTING; break;
    }
    DWORD attributes = FILE_ATTRIBUTE_NORMAL;
    if ((flags & _O_CREAT) && !(mode & 0200))
        attributes |= FILE_ATTRIBUTE_READONLY;
    attributes |= FILE_FLAG_BACKUP_SEMANTICS;  // a directory opens too
    if (flags & kSync)
        attributes |= FILE_FLAG_WRITE_THROUGH;
    const std::wstring w = wide(path);
    const HANDLE h = ::CreateFileW(w.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                   disposition, attributes, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = ::GetLastError();
        if (e == ERROR_ACCESS_DENIED && (access & (FILE_WRITE_DATA | FILE_APPEND_DATA))) {
            const DWORD a = ::GetFileAttributesW(w.c_str());
            if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY))
                return EISDIR;
        }
        if (e == ERROR_FILE_EXISTS)  // without O_EXCL it is a directory in the way (as libuv)
            return (flags & _O_CREAT) && !(flags & _O_EXCL) ? EISDIR : EEXIST;
        return errnoOfWin32(e);
    }
    fd = ::_open_osfhandle(intptr_t(h), (flags & (_O_RDONLY | _O_WRONLY | _O_RDWR | _O_APPEND)) | _O_BINARY);
    if (fd < 0) {
        ::CloseHandle(h);
        return EMFILE;
    }
    return 0;
}

int close(int fd) noexcept { return ::_close(fd) == 0 ? 0 : EBADF; }

int read(int fd, void* buffer, std::size_t length, std::int64_t position, std::size_t& done) noexcept
{
    done = 0;
    const HANDLE h = handleOf(fd);
    if (h == INVALID_HANDLE_VALUE)
        return EBADF;
    OVERLAPPED at{};
    if (position >= 0) {
        at.Offset = DWORD(position);
        at.OffsetHigh = DWORD(std::uint64_t(position) >> 32);
    }
    DWORD n = 0;
    if (::ReadFile(h, buffer, DWORD(length > 0x7FFFF000 ? 0x7FFFF000 : length), &n, position >= 0 ? &at : nullptr)) {
        done = n;
        return 0;
    }
    const DWORD e = ::GetLastError();
    // The end of a file read at a position, and of a pipe whose other end is gone: no error, 0 bytes.
    if (e == ERROR_HANDLE_EOF || e == ERROR_BROKEN_PIPE)
        return 0;
    return errnoOfWin32(e);
}

int write(int fd, const void* data, std::size_t length, std::int64_t position, std::size_t& done) noexcept
{
    done = 0;
    const HANDLE h = handleOf(fd);
    if (h == INVALID_HANDLE_VALUE)
        return EBADF;
    OVERLAPPED at{};
    if (position >= 0) {
        at.Offset = DWORD(position);
        at.OffsetHigh = DWORD(std::uint64_t(position) >> 32);
    }
    DWORD n = 0;
    if (!::WriteFile(h, data, DWORD(length > 0x7FFFF000 ? 0x7FFFF000 : length), &n, position >= 0 ? &at : nullptr))
        return lastError();
    done = n;
    return 0;
}

int writeAll(int fd, const void* data, std::size_t length) noexcept
{
    const char* p = static_cast<const char*>(data);
    while (length > 0) {
        std::size_t n = 0;
        if (const int e = write(fd, p, length, -1, n))
            return e;
        p += n;
        length -= n;
    }
    return 0;
}

int fsync(int fd, bool) noexcept
{
    const HANDLE h = handleOf(fd);
    if (h == INVALID_HANDLE_VALUE)
        return EBADF;
    return ::FlushFileBuffers(h) ? 0 : lastError();
}

int ftruncate(int fd, std::uint64_t length) noexcept
{
    const HANDLE h = handleOf(fd);
    if (h == INVALID_HANDLE_VALUE)
        return EBADF;
    FILE_END_OF_FILE_INFO end;
    end.EndOfFile.QuadPart = LONGLONG(length);
    return ::SetFileInformationByHandle(h, FileEndOfFileInfo, &end, sizeof end) ? 0 : lastError();
}

int readFile(const char* path, std::string& out)
{
    Handle f{::CreateFileW(wide(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    if (f.h == INVALID_HANDLE_VALUE)
        return lastError();
    std::size_t want = 0;
    BY_HANDLE_FILE_INFORMATION info;
    if (::GetFileInformationByHandle(f.h, &info)) {
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            return EISDIR;
        want = std::size_t((std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow);
    }
    const std::size_t base = out.size();
    // The size the file says, and one more byte to see the end without a second call.
    std::size_t capacity = want + 1 > 4096 ? want + 1 : 4096;
    out.resize(base + capacity);
    std::size_t have = 0;
    for (;;) {
        if (have == capacity) {
            capacity *= 2;
            out.resize(base + capacity);
        }
        const std::size_t ask = capacity - have;
        DWORD n = 0;
        if (!::ReadFile(f.h, &out[base + have], DWORD(ask > 0x7FFFF000 ? 0x7FFFF000 : ask), &n, nullptr)) {
            const DWORD e = ::GetLastError();
            if (e == ERROR_HANDLE_EOF || e == ERROR_BROKEN_PIPE)
                break;
            out.resize(base + have);
            return errnoOfWin32(e);
        }
        if (n == 0)
            break;
        have += n;
    }
    out.resize(base + have);
    return 0;
}

int writeFile(const char* path, const void* data, std::size_t length, unsigned mode, bool append, bool exclusive) noexcept
{
    int fd = -1;
    const int flags = _O_WRONLY | _O_CREAT | (append ? _O_APPEND : _O_TRUNC) | (exclusive ? _O_EXCL : 0);
    if (const int e = open(path, flags, mode, fd))
        return e;
    const int result = writeAll(fd, data, length);
    const int closed = close(fd);
    return result ? result : closed;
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
        E(EOPNOTSUPP)
#undef E
        default: return "UNKNOWN";
    }
}

std::string errorText(int error)
{
    // The words of the C library on Linux (and in Node's messages there), lower case: the C runtime of Windows has no
    // text for the network's errors, and words others differently.
    switch (error) {
        case EPERM: return "operation not permitted";
        case ENOENT: return "no such file or directory";
        case ESRCH: return "no such process";
        case EINTR: return "interrupted system call";
        case EIO: return "input/output error";
        case ENXIO: return "no such device or address";
        case E2BIG: return "argument list too long";
        case ENOEXEC: return "exec format error";
        case EBADF: return "bad file descriptor";
        case ECHILD: return "no child processes";
        case EAGAIN: return "resource temporarily unavailable";
        case ENOMEM: return "cannot allocate memory";
        case EACCES: return "permission denied";
        case EFAULT: return "bad address";
        case EBUSY: return "device or resource busy";
        case EEXIST: return "file exists";
        case EXDEV: return "invalid cross-device link";
        case ENODEV: return "no such device";
        case ENOTDIR: return "not a directory";
        case EISDIR: return "is a directory";
        case EINVAL: return "invalid argument";
        case ENFILE: return "too many open files in system";
        case EMFILE: return "too many open files";
        case ENOTTY: return "inappropriate ioctl for device";
        case ETXTBSY: return "text file busy";
        case EFBIG: return "file too large";
        case ENOSPC: return "no space left on device";
        case ESPIPE: return "illegal seek";
        case EROFS: return "read-only file system";
        case EMLINK: return "too many links";
        case EPIPE: return "broken pipe";
        case EDOM: return "numerical argument out of domain";
        case ERANGE: return "numerical result out of range";
        case EDEADLK: return "resource deadlock avoided";
        case ENAMETOOLONG: return "file name too long";
        case ENOLCK: return "no locks available";
        case ENOSYS: return "function not implemented";
        case ENOTEMPTY: return "directory not empty";
        case ELOOP: return "too many levels of symbolic links";
        case ENOTSUP:
        case EOPNOTSUPP: return "operation not supported";
        case EADDRINUSE: return "address already in use";
        case EADDRNOTAVAIL: return "cannot assign requested address";
        case ENETDOWN: return "network is down";
        case ENETUNREACH: return "network is unreachable";
        case ECONNABORTED: return "software caused connection abort";
        case ECONNRESET: return "connection reset by peer";
        case ENOBUFS: return "no buffer space available";
        case EISCONN: return "transport endpoint is already connected";
        case ENOTCONN: return "transport endpoint is not connected";
        case ETIMEDOUT: return "connection timed out";
        case ECONNREFUSED: return "connection refused";
        case EHOSTUNREACH: return "no route to host";
        case EALREADY: return "operation already in progress";
        case EINPROGRESS: return "operation now in progress";
        case ENOTSOCK: return "socket operation on non-socket";
        case EDESTADDRREQ: return "destination address required";
        case EMSGSIZE: return "message too long";
        case EPROTOTYPE: return "protocol wrong type for socket";
        case ENOPROTOOPT: return "protocol not available";
        case EPROTONOSUPPORT: return "protocol not supported";
        case EAFNOSUPPORT: return "address family not supported by protocol";
        case ECANCELED: return "operation canceled";
        case EOVERFLOW: return "value too large for defined data type";
        case EILSEQ: return "invalid or incomplete multibyte or wide character";
        default: return "unknown error " + std::to_string(error);
    }
}

}  // namespace fs
}  // namespace sys
