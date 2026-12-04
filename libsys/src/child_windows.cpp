// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sys/child.hpp on Windows, as libuv starts processes for Node: CreateProcessW with a command line quoted by the C
// runtime's rules, a UTF-16 environment block, and the three standard handles as the only ones the child inherits. The
// parent's ends of the pipes are overlapped named pipes, as C runtime descriptors, for a loop on an I/O completion port.
#include "sys/child.hpp"

#include <winsock2.h>
#include <windows.h>
#include <fcntl.h>
#include <io.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cwctype>
#include <mutex>
#include <unordered_map>

#include "sys/errno.hpp"

namespace sys {

namespace {

struct Child
{
    HANDLE process = nullptr;
    int signal = 0;  ///< the signal it was killed with by killChild, else 0
};

std::mutex& childrenLock()
{
    static std::mutex m;
    return m;
}
std::unordered_map<int, Child>& children()
{
    static std::unordered_map<int, Child> all;
    return all;
}

std::wstring wide(std::string_view utf8)
{
    if (utf8.empty())
        return std::wstring();
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), int(utf8.size()), nullptr, 0);
    std::wstring out(std::size_t(n), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), int(utf8.size()), out.data(), n);
    return out;
}

std::string utf8(std::wstring_view w)
{
    if (w.empty())
        return std::string();
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    std::string out(std::size_t(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

/// One argument as the C runtime's parser reads it back (libuv's quote_cmd_arg).
void appendQuoted(std::wstring& line, const std::wstring& arg)
{
    if (arg.empty()) {
        line += L"\"\"";
        return;
    }
    if (arg.find_first_of(L" \t\"") == std::wstring::npos) {
        line += arg;
        return;
    }
    if (arg.find_first_of(L"\"\\") == std::wstring::npos) {
        line += L'"';
        line += arg;
        line += L'"';
        return;
    }
    line += L'"';
    std::size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
            continue;
        }
        if (c == L'"')
            line.append(backslashes * 2 + 1, L'\\');
        else
            line.append(backslashes, L'\\');
        backslashes = 0;
        line += c;
    }
    line.append(backslashes * 2, L'\\');
    line += L'"';
}

bool hasSeparator(std::string_view p) { return p.find_first_of("/\\") != std::string_view::npos || (p.size() > 1 && p[1] == ':'); }

bool isFile(const std::wstring& p)
{
    const DWORD a = ::GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

/// `base` as it is, or with the first of the extensions of PATHEXT that names a file.
std::wstring withExtension(const std::wstring& base)
{
    const std::size_t dot = base.find_last_of(L'.'), slash = base.find_last_of(L"/\\");
    const bool hasExtension = dot != std::wstring::npos && (slash == std::wstring::npos || dot > slash);
    if (hasExtension && isFile(base))
        return base;
    wchar_t exts[512];
    const DWORD n = ::GetEnvironmentVariableW(L"PATHEXT", exts, 512);
    const std::wstring list = n > 0 && n < 512 ? std::wstring(exts, n) : std::wstring(L".COM;.EXE;.BAT;.CMD");
    std::size_t start = 0;
    while (start < list.size()) {
        std::size_t end = list.find(L';', start);
        if (end == std::wstring::npos)
            end = list.size();
        const std::wstring candidate = base + list.substr(start, end - start);
        if (end > start && isFile(candidate))
            return candidate;
        start = end + 1;
    }
    return std::wstring();
}

bool endsWithNoCase(const std::wstring& s, const wchar_t* tail)
{
    const std::size_t n = std::wcslen(tail);
    return s.size() >= n && _wcsicmp(s.c_str() + s.size() - n, tail) == 0;
}

/// The environment block: the parent's (with `inherit`) under `overrides`, sorted without regard to case, as Windows
/// keeps it.
std::wstring environmentBlock(const std::vector<std::string>& overrides, bool inherit)
{
    std::vector<std::wstring> entries;
    for (const std::string& o : overrides)
        entries.push_back(wide(o));
    const auto nameOf = [](const std::wstring& e) {
        // "=C:=C:\x": a name that starts with '='.
        const std::size_t eq = e.find(L'=', 1);
        return e.substr(0, eq == std::wstring::npos ? e.size() : eq);
    };
    if (inherit) {
        wchar_t* env = ::GetEnvironmentStringsW();
        for (const wchar_t* e = env; e && *e; e += std::wcslen(e) + 1) {
            const std::wstring entry(e), name = nameOf(entry);
            bool overridden = false;
            for (const std::string& o : overrides)
                if (_wcsicmp(nameOf(wide(o)).c_str(), name.c_str()) == 0)
                    overridden = true;
            if (!overridden)
                entries.push_back(entry);
        }
        ::FreeEnvironmentStringsW(env);
    }
    std::sort(entries.begin(), entries.end(), [&](const std::wstring& a, const std::wstring& b) {
        return _wcsicmp(nameOf(a).c_str(), nameOf(b).c_str()) < 0;
    });
    std::wstring block;
    for (const std::wstring& e : entries) {
        block += e;
        block += L'\0';
    }
    block += L'\0';
    return block;
}

/// PATH as the child will see it: from the overrides, else the parent's.
std::string pathFor(const SpawnOptions& options)
{
    for (const std::string& o : options.env)
        if (o.size() >= 5 && _strnicmp(o.c_str(), "PATH=", 5) == 0)
            return o.substr(5);
    if (!options.inheritEnv)
        return std::string();
    wchar_t buffer[32768];
    const DWORD n = ::GetEnvironmentVariableW(L"PATH", buffer, 32768);
    return n > 0 && n < 32768 ? utf8(std::wstring_view(buffer, n)) : std::string();
}

std::atomic<unsigned> pipeSerial{0};

/// A pipe for one of the child's standard handles: the parent's end overlapped and not inherited, the child's end
/// inheritable. `parentReads`: the child writes into it (stdout, stderr).
int makePipe(bool parentReads, HANDLE& parent, HANDLE& child)
{
    const std::wstring name = L"\\\\.\\pipe\\libcore-child-" + std::to_wstring(::GetCurrentProcessId()) + L"-" +
                              std::to_wstring(pipeSerial.fetch_add(1));
    parent = ::CreateNamedPipeW(name.c_str(),
                                (parentReads ? PIPE_ACCESS_INBOUND : PIPE_ACCESS_OUTBOUND) | FILE_FLAG_OVERLAPPED |
                                    FILE_FLAG_FIRST_PIPE_INSTANCE,
                                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536,
                                0, nullptr);
    if (parent == INVALID_HANDLE_VALUE)
        return errnoOfWin32(::GetLastError());
    SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    child = ::CreateFileW(name.c_str(), parentReads ? GENERIC_WRITE | FILE_READ_ATTRIBUTES : GENERIC_READ | FILE_WRITE_ATTRIBUTES,
                          0, &inherit, OPEN_EXISTING, 0, nullptr);
    if (child == INVALID_HANDLE_VALUE) {
        const int e = errnoOfWin32(::GetLastError());
        ::CloseHandle(parent);
        parent = nullptr;
        return e;
    }
    return 0;
}

/// An inheritable duplicate of `h` (the child's standard handle from one of the parent's).
HANDLE inheritable(HANDLE h)
{
    HANDLE out = nullptr;
    if (h == nullptr || h == INVALID_HANDLE_VALUE ||
        !::DuplicateHandle(::GetCurrentProcess(), h, ::GetCurrentProcess(), &out, 0, TRUE, DUPLICATE_SAME_ACCESS))
        return nullptr;
    return out;
}

void closeHandle(HANDLE& h)
{
    if (h && h != INVALID_HANDLE_VALUE)
        ::CloseHandle(h);
    h = nullptr;
}

int fdOf(HANDLE h, int flags)
{
    const int fd = ::_open_osfhandle(intptr_t(h), flags | _O_BINARY);
    if (fd < 0)
        ::CloseHandle(h);
    return fd;
}

}  // namespace

std::string findProgram(std::string_view program, std::string_view path)
{
    if (program.empty())
        return std::string();
    const std::wstring p = wide(program);
    if (hasSeparator(program)) {
        const std::wstring found = withExtension(p);
        return found.empty() ? std::string() : utf8(found);
    }
    // The current directory first, then PATH, as libuv searches.
    if (const std::wstring here = withExtension(p); !here.empty())
        return utf8(here);
    const std::wstring dirs = wide(path);
    std::size_t start = 0;
    while (start < dirs.size()) {
        std::size_t end = dirs.find(L';', start);
        if (end == std::wstring::npos)
            end = dirs.size();
        std::wstring dir = dirs.substr(start, end - start);
        if (dir.size() >= 2 && dir.front() == L'"' && dir.back() == L'"')
            dir = dir.substr(1, dir.size() - 2);
        if (!dir.empty()) {
            if (dir.back() != L'\\' && dir.back() != L'/')
                dir += L'\\';
            if (const std::wstring found = withExtension(dir + p); !found.empty())
                return utf8(found);
        }
        start = end + 1;
    }
    return std::string();
}

int spawnChild(const SpawnOptions& options, SpawnResult& out)
{
    out = SpawnResult{};
    if (options.argv.empty() && options.file.empty())
        return EINVAL;
    const std::string name = options.file.empty() ? options.argv[0] : options.file;
    std::string program = findProgram(name, pathFor(options));
    if (program.empty() && !options.cwd.empty() && hasSeparator(name))
        program = findProgram(options.cwd + "\\" + name, std::string());
    if (program.empty())
        return ENOENT;
    const std::wstring application = wide(program);

    std::wstring line;
    const std::vector<std::string> args = options.argv.empty() ? std::vector<std::string>{options.file} : options.argv;
    for (std::size_t i = 0; i < args.size(); ++i) {
        if (i)
            line += L' ';
        if (options.verbatimArguments)
            line += wide(args[i]);
        else
            appendQuoted(line, wide(args[i]));
    }
    // A batch file runs in cmd.exe, which reads the whole line once more.
    std::wstring applicationToRun = application;
    if (endsWithNoCase(application, L".cmd") || endsWithNoCase(application, L".bat")) {
        wchar_t system[MAX_PATH];
        ::GetSystemDirectoryW(system, MAX_PATH);
        applicationToRun = std::wstring(system) + L"\\cmd.exe";
        line = L"cmd.exe /d /s /c \"" + line + L"\"";
    }

    HANDLE parentEnd[3] = {nullptr, nullptr, nullptr}, childEnd[3] = {nullptr, nullptr, nullptr};
    auto cleanup = [&] {
        for (int i = 0; i < 3; ++i) {
            closeHandle(parentEnd[i]);
            closeHandle(childEnd[i]);
        }
    };
    const bool console = options.pseudoConsole != nullptr;
    for (int i = 0; i < 3 && !console; ++i) {
        switch (options.stdio[i]) {
            case SpawnOptions::Stdio::Pipe:
                if (int e = makePipe(i != 0, parentEnd[i], childEnd[i])) {
                    cleanup();
                    return e;
                }
                break;
            case SpawnOptions::Stdio::Ignore: {
                SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
                childEnd[i] = ::CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &inherit,
                                            OPEN_EXISTING, 0, nullptr);
                break;
            }
            case SpawnOptions::Stdio::Fd: childEnd[i] = inheritable(HANDLE(::_get_osfhandle(options.stdioFd[i]))); break;
            case SpawnOptions::Stdio::Inherit:
                childEnd[i] = inheritable(::GetStdHandle(i == 0 ? STD_INPUT_HANDLE : i == 1 ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE));
                break;
        }
    }

    if (options.mergeStderr && !console) {
        closeHandle(parentEnd[2]);
        closeHandle(childEnd[2]);
        childEnd[2] = inheritable(childEnd[1]);
    }

    // Only the three standard handles are inherited, whatever else of the parent's is inheritable at this moment.
    HANDLE inheritList[3];
    DWORD inheritCount = 0;
    for (HANDLE h : childEnd)
        if (h && h != INVALID_HANDLE_VALUE && std::find(inheritList, inheritList + inheritCount, h) == inheritList + inheritCount)
            inheritList[inheritCount++] = h;
    SIZE_T attributeBytes = 0;
    ::InitializeProcThreadAttributeList(nullptr, 3, 0, &attributeBytes);
    std::vector<unsigned char> attributeStorage(attributeBytes);
    auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributeStorage.data());
    ::InitializeProcThreadAttributeList(attributes, 3, 0, &attributeBytes);
    HANDLE job = options.job;
    if (job)
        ::UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, &job, sizeof job, nullptr, nullptr);
    if (inheritCount)
        ::UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inheritList, inheritCount * sizeof(HANDLE),
                                    nullptr, nullptr);
    if (console)
        ::UpdateProcThreadAttribute(attributes, 0, 0x00020016 /* PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE */, options.pseudoConsole,
                                    sizeof(void*), nullptr, nullptr);

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof si;
    // (On a pseudo console the three handles are null: the child opens the console's. Without the flag it would take
    // the parent's, when they are not a console.)
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = childEnd[0];
    si.StartupInfo.hStdOutput = childEnd[1];
    si.StartupInfo.hStdError = childEnd[2];
    si.lpAttributeList = attributes;

    const std::wstring env = environmentBlock(options.env, options.inheritEnv);
    const std::wstring cwd = wide(options.cwd);
    DWORD flags = CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    if (options.detached && !console)
        flags |= DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    PROCESS_INFORMATION pi{};
    const BOOL ok = ::CreateProcessW(applicationToRun.c_str(), line.data(), nullptr, nullptr, inheritCount ? TRUE : FALSE,
                                     flags, const_cast<wchar_t*>(env.c_str()), cwd.empty() ? nullptr : cwd.c_str(),
                                     &si.StartupInfo, &pi);
    const DWORD error = ok ? 0 : ::GetLastError();
    ::DeleteProcThreadAttributeList(attributes);
    for (HANDLE& h : childEnd)
        closeHandle(h);
    if (!ok) {
        cleanup();
        return errnoOfWin32(error);
    }
    ::CloseHandle(pi.hThread);
    out.pid = int(pi.dwProcessId);
    {
        std::lock_guard<std::mutex> lock(childrenLock());
        children()[out.pid] = Child{pi.hProcess, 0};
    }
    if (parentEnd[0]) {
        out.stdinFd = fdOf(parentEnd[0], _O_WRONLY);
        parentEnd[0] = nullptr;
    }
    if (parentEnd[1]) {
        out.stdoutFd = fdOf(parentEnd[1], _O_RDONLY);
        parentEnd[1] = nullptr;
    }
    if (parentEnd[2]) {
        out.stderrFd = fdOf(parentEnd[2], _O_RDONLY);
        parentEnd[2] = nullptr;
    }
    return 0;
}

void* childHandle(int pid) noexcept
{
    std::lock_guard<std::mutex> lock(childrenLock());
    const auto it = children().find(pid);
    return it == children().end() ? nullptr : it->second.process;
}

int killChild(int pid, int signal) noexcept
{
    std::lock_guard<std::mutex> lock(childrenLock());
    const auto it = children().find(pid);
    if (it == children().end())
        return ESRCH;
    DWORD code = 0;
    if (::GetExitCodeProcess(it->second.process, &code) && code != STILL_ACTIVE)
        return ESRCH;
    if (signal == 0)
        return 0;
    if (!::TerminateProcess(it->second.process, 1))
        return errnoOfWin32(::GetLastError());
    it->second.signal = signal;
    return 0;
}

int waitChild(int pid, bool block, ChildStatus& status)
{
    HANDLE process;
    int signal;
    {
        std::lock_guard<std::mutex> lock(childrenLock());
        const auto it = children().find(pid);
        if (it == children().end())
            return ECHILD;
        process = it->second.process;
        signal = it->second.signal;
    }
    if (::WaitForSingleObject(process, block ? INFINITE : 0) == WAIT_TIMEOUT) {
        status.exited = false;
        return 0;
    }
    DWORD code = 0;
    ::GetExitCodeProcess(process, &code);
    status.exited = true;
    if (signal) {
        status.exitCode = -1;
        status.signal = signal;
    } else {
        status.exitCode = int(code);
        status.signal = 0;
    }
    std::lock_guard<std::mutex> lock(childrenLock());
    signal = children()[pid].signal;  // a kill after the wait began still names its signal
    if (signal && !status.signal) {
        status.exitCode = -1;
        status.signal = signal;
    }
    ::CloseHandle(process);
    children().erase(pid);
    return 0;
}

int runChild(const SpawnOptions& options, std::string_view input, std::chrono::milliseconds timeout,
             std::size_t maxBuffer, int killSignal, RunResult& out)
{
    out = RunResult{};
    SpawnResult child;
    if (int e = spawnChild(options, child))
        return e;
    // The three pipes at once through overlapped operations, each with an event to wait on.
    struct Stream
    {
        int fd = -1;
        HANDLE h = nullptr;
        OVERLAPPED ov{};
        bool busy = false;
        std::string* sink = nullptr;
        char buffer[65536];
    } streams[3];
    streams[0].fd = child.stdinFd;
    streams[1].fd = child.stdoutFd;
    streams[1].sink = &out.out;
    streams[2].fd = child.stderrFd;
    streams[2].sink = &out.err;
    for (Stream& s : streams) {
        if (s.fd >= 0) {
            s.h = HANDLE(::_get_osfhandle(s.fd));
            s.ov.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        }
    }
    auto finish = [](Stream& s) {
        if (s.busy) {
            ::CancelIoEx(s.h, &s.ov);
            DWORD n;
            ::GetOverlappedResult(s.h, &s.ov, &n, TRUE);
            s.busy = false;
        }
        if (s.fd >= 0)
            ::_close(s.fd);
        if (s.ov.hEvent)
            ::CloseHandle(s.ov.hEvent);
        s.fd = -1;
        s.h = nullptr;
        s.ov.hEvent = nullptr;
    };
    std::size_t written = 0;
    if (streams[0].fd >= 0 && input.empty())
        finish(streams[0]);
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        // Start what is not running yet: a write of the rest of the input, a read of each output.
        for (int i = 0; i < 3; ++i) {
            Stream& s = streams[i];
            while (s.fd >= 0 && !s.busy) {
                ::ResetEvent(s.ov.hEvent);
                DWORD n = 0;
                const BOOL ok = i == 0 ? ::WriteFile(s.h, input.data() + written, DWORD(std::min<std::size_t>(input.size() - written, 1u << 20)), &n, &s.ov)
                                       : ::ReadFile(s.h, s.buffer, sizeof s.buffer, &n, &s.ov);
                if (!ok && ::GetLastError() == ERROR_IO_PENDING) {
                    s.busy = true;
                    break;
                }
                if (!ok || (i != 0 && n == 0)) {
                    finish(s);  // the end, or the other side gone
                    break;
                }
                // Done at once: take it and start the next.
                if (i == 0) {
                    written += n;
                    if (written == input.size())
                        finish(s);
                } else {
                    s.sink->append(s.buffer, n);
                }
            }
        }
        HANDLE events[3];
        int which[3], count = 0;
        for (int i = 0; i < 3; ++i)
            if (streams[i].busy) {
                events[count] = streams[i].ov.hEvent;
                which[count++] = i;
            }
        if (count == 0)
            break;
        DWORD wait = INFINITE;
        if (timeout.count() > 0) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            wait = left.count() > 0 ? DWORD(left.count()) : 0;
        }
        const DWORD r = ::WaitForMultipleObjects(DWORD(count), events, FALSE, wait);
        if (r == WAIT_TIMEOUT) {
            out.timedOut = true;
            killChild(child.pid, killSignal);
            break;
        }
        if (r >= WAIT_OBJECT_0 + DWORD(count))
            break;
        Stream& s = streams[which[r - WAIT_OBJECT_0]];
        DWORD n = 0;
        const BOOL ok = ::GetOverlappedResult(s.h, &s.ov, &n, FALSE);
        s.busy = false;
        if (&s == &streams[0]) {
            written += n;
            if (!ok || written == input.size())
                finish(s);
            continue;
        }
        if (!ok || n == 0) {
            finish(s);
            continue;
        }
        s.sink->append(s.buffer, n);
        if (maxBuffer && s.sink->size() > maxBuffer) {
            s.sink->resize(maxBuffer);
            out.overflow = true;
            killChild(child.pid, killSignal);
            break;
        }
    }
    for (Stream& s : streams)
        finish(s);
    return waitChild(child.pid, true, out.status);
}

}  // namespace sys
