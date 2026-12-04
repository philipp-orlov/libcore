// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sys/child.hpp"

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>

#if defined(__linux__)
#include <sys/syscall.h>
#endif
#if defined(__APPLE__)
#include <spawn.h>
#include <sys/event.h>
#endif

extern char** environ;

namespace sys {

namespace {

void closeFd(int& fd) noexcept
{
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

int makePipe(int fds[2]) noexcept
{
#if defined(__linux__)
    return ::pipe2(fds, O_CLOEXEC) == 0 ? 0 : errno;
#else
    if (::pipe(fds) != 0)
        return errno;
    ::fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    ::fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    return 0;
#endif
}

void setNonBlocking(int fd) noexcept { ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK); }

bool isExecutable(const std::string& p)
{
    struct stat st;
    return ::stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode) && ::access(p.c_str(), X_OK) == 0;
}

/// Exit of a child whose exec failed: the parent learns why from the pipe and reaps it.
[[noreturn]] void childFail(int reportFd, int error) noexcept
{
    ssize_t r = ::write(reportFd, &error, sizeof error);
    (void)r;
    ::_exit(127);
}

#if defined(__APPLE__)
/// Start the child with posix_spawn: the same descriptors, signals, session and directory as the fork path gives.
int spawnDirect(const SpawnOptions& options, const char* program, char* const* argv, char* const* envp,
                const int pipes[3][2], int devNull, pid_t& pid) noexcept
{
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    if (int e = ::posix_spawn_file_actions_init(&actions))
        return e;
    if (int e = ::posix_spawnattr_init(&attr)) {
        ::posix_spawn_file_actions_destroy(&actions);
        return e;
    }
    int target[3];
    int moved[3] = {-1, -1, -1};
    int error = 0;
    for (int i = 0; i < 3; ++i) {
        switch (options.stdio[i]) {
            case SpawnOptions::Stdio::Inherit: target[i] = i; break;
            case SpawnOptions::Stdio::Pipe: target[i] = i == 0 ? pipes[i][0] : pipes[i][1]; break;
            case SpawnOptions::Stdio::Ignore: target[i] = devNull; break;
            case SpawnOptions::Stdio::Fd: target[i] = options.stdioFd[i]; break;
        }
    }
    // A source that is itself 0..2 would be overwritten by an earlier dup2: move such sources up first.
    for (int i = 0; i < 3 && !error; ++i) {
        if (target[i] >= 0 && target[i] < 3 && target[i] != i) {
            moved[i] = ::fcntl(target[i], F_DUPFD_CLOEXEC, 3);
            if (moved[i] < 0)
                error = errno;
            target[i] = moved[i];
        }
    }
    for (int i = 0; i < 3 && !error; ++i) {
        if (target[i] == i)
            error = ::posix_spawn_file_actions_addinherit_np(&actions, i);
        else if (target[i] >= 0)
            error = ::posix_spawn_file_actions_adddup2(&actions, target[i], i);
    }
    // (The name without _np is in macOS 26 and later only.)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if (!error && !options.cwd.empty())
        error = ::posix_spawn_file_actions_addchdir_np(&actions, options.cwd.c_str());
#pragma clang diagnostic pop
    if (!error) {
        // Signals the parent ignored, handled or blocked are back to their defaults.
        sigset_t all, none;
        sigfillset(&all);
        sigdelset(&all, SIGKILL);
        sigdelset(&all, SIGSTOP);
        sigemptyset(&none);
        ::posix_spawnattr_setsigdefault(&attr, &all);
        ::posix_spawnattr_setsigmask(&attr, &none);
        ::posix_spawnattr_setflags(&attr, short(POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK |
                                                (options.detached ? POSIX_SPAWN_SETSID : 0)));
        error = ::posix_spawn(&pid, program, &actions, &attr, argv, envp);
    }
    for (int fd : moved)
        if (fd >= 0)
            ::close(fd);
    ::posix_spawnattr_destroy(&attr);
    ::posix_spawn_file_actions_destroy(&actions);
    return error;
}
#endif

}  // namespace

std::string findProgram(std::string_view program, std::string_view path)
{
    if (program.empty())
        return std::string();
    if (program.find('/') != std::string_view::npos)
        return std::string(program);
    std::size_t start = 0;
    while (start <= path.size()) {
        std::size_t end = path.find(':', start);
        if (end == std::string_view::npos)
            end = path.size();
        std::string dir(path.substr(start, end - start));
        if (dir.empty())
            dir = ".";
        std::string candidate = dir + "/" + std::string(program);
        if (isExecutable(candidate))
            return candidate;
        start = end + 1;
    }
    return std::string();
}

int spawnChild(const SpawnOptions& options, SpawnResult& out)
{
    out = SpawnResult{};
    if (options.argv.empty() && options.file.empty())
        return EINVAL;

    // Everything the child needs is made here, before the fork: between fork and exec it may call only what is
    // async-signal-safe.
    std::vector<std::string> envStrings;
    if (options.inheritEnv) {
        for (char** e = environ; e && *e; ++e) {
            const char* eq = std::strchr(*e, '=');
            const std::size_t nameLen = eq ? std::size_t(eq - *e) : std::strlen(*e);
            bool overridden = false;
            for (const std::string& o : options.env)
                if (o.size() > nameLen && o[nameLen] == '=' && o.compare(0, nameLen, *e, nameLen) == 0)
                    overridden = true;
            if (!overridden)
                envStrings.emplace_back(*e);
        }
    }
    for (const std::string& o : options.env)
        envStrings.push_back(o);
    std::vector<char*> envp;
    for (std::string& s : envStrings)
        envp.push_back(&s[0]);
    envp.push_back(nullptr);

    std::vector<std::string> argvStrings = options.argv;
    if (argvStrings.empty())
        argvStrings.push_back(options.file);
    std::vector<char*> argv;
    for (std::string& s : argvStrings)
        argv.push_back(&s[0]);
    argv.push_back(nullptr);

    std::string program = options.file.empty() ? argvStrings[0] : options.file;
    if (program.find('/') == std::string::npos) {
        std::string pathValue;
        bool found = false;
        for (const std::string& o : options.env)
            if (o.compare(0, 5, "PATH=") == 0) {
                pathValue = o.substr(5);
                found = true;
            }
        if (!found && options.inheritEnv) {
            const char* p = std::getenv("PATH");
            pathValue = p ? p : "/usr/local/bin:/usr/bin:/bin";
        }
        program = findProgram(program, pathValue);
        if (program.empty())
            return ENOENT;
    } else if (!options.cwd.empty() && program[0] != '/') {
        // A relative program path is relative to the child's directory, as the child sees it.
    }

    int pipes[3][2] = {{-1, -1}, {-1, -1}, {-1, -1}};
    // volatile: it lives across vfork, and GCC (-Wclobbered) cannot see that the child only reads it.
    volatile int devNull = -1;
    int report[2] = {-1, -1};
    auto cleanup = [&] {
        for (auto& p : pipes) {
            closeFd(p[0]);
            closeFd(p[1]);
        }
        int nullFd = devNull;
        closeFd(nullFd);
        devNull = nullFd;
        closeFd(report[0]);
        closeFd(report[1]);
    };
    for (int i = 0; i < 3; ++i) {
        if (options.stdio[i] == SpawnOptions::Stdio::Pipe) {
            if (int e = makePipe(pipes[i])) {
                cleanup();
                return e;
            }
        } else if (options.stdio[i] == SpawnOptions::Stdio::Ignore && devNull < 0) {
            devNull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
        }
    }
    if (int e = makePipe(report)) {
        cleanup();
        return e;
    }
    // The child's descriptors from 3 up are taken by `extraFds`: the report pipe stays above them.
    const int extraCount = int(std::min<std::size_t>(options.extraFds.size(), 8));
    if (report[1] < 3 + extraCount) {
        const int moved = ::fcntl(report[1], F_DUPFD_CLOEXEC, 3 + extraCount);
        if (moved < 0) {
            const int e = errno;
            cleanup();
            return e;
        }
        ::close(report[1]);
        report[1] = moved;
    }

#if defined(__linux__)
    // vfork, as glibc's posix_spawn: the child shares the parent's memory until it calls exec, so no page tables are
    // copied (fork of a large process costs a millisecond and more). The parent waits meanwhile. All signals are blocked
    // around it, so that no handler of the parent's runs in the child on the shared memory; the child resets the
    // handlers before it unblocks them.
    sigset_t allSignals, savedMask;
    sigfillset(&allSignals);
    ::pthread_sigmask(SIG_SETMASK, &allSignals, &savedMask);
    const pid_t pid = ::vfork();
    if (pid != 0)
        ::pthread_sigmask(SIG_SETMASK, &savedMask, nullptr);
#elif defined(__APPLE__)
    // posix_spawn where it can do the work: macOS starts a process faster with it than with fork and exec. It cannot
    // set the user or the group, give the session its terminal, or place descriptors above 2.
    const bool viaSpawn = options.uid < 0 && options.gid < 0 && !options.controllingTty && options.extraFds.empty();
    pid_t spawned = -1;
    if (viaSpawn) {
        if (int e = spawnDirect(options, program.c_str(), argv.data(), envp.data(), pipes, devNull, spawned)) {
            cleanup();
            return e;
        }
    }
    const pid_t pid = viaSpawn ? spawned : ::fork();
#else
    const pid_t pid = ::fork();
#endif
    if (pid < 0) {
        const int e = errno;
        cleanup();
        return e;
    }
    if (pid == 0) {
        // The child. Descriptors 0..2 first, from what each was asked to be.
        int target[3];
        for (int i = 0; i < 3; ++i) {
            switch (options.stdio[i]) {
                case SpawnOptions::Stdio::Inherit: target[i] = i; break;
                case SpawnOptions::Stdio::Pipe: target[i] = i == 0 ? pipes[i][0] : pipes[i][1]; break;
                case SpawnOptions::Stdio::Ignore: target[i] = devNull; break;
                case SpawnOptions::Stdio::Fd: target[i] = options.stdioFd[i]; break;
            }
        }
        // A source that is itself 0..2 would be overwritten by an earlier dup2: move such sources up first.
        for (int i = 0; i < 3; ++i) {
            if (target[i] >= 0 && target[i] < 3 && target[i] != i) {
                const int moved = ::fcntl(target[i], F_DUPFD_CLOEXEC, 3);
                if (moved < 0)
                    childFail(report[1], errno);
                target[i] = moved;
            }
        }
        for (int i = 0; i < 3; ++i) {
            if (target[i] == i) {
                const int flags = ::fcntl(i, F_GETFD);
                if (flags >= 0)
                    ::fcntl(i, F_SETFD, flags & ~FD_CLOEXEC);
            } else if (target[i] >= 0 && ::dup2(target[i], i) < 0) {
                childFail(report[1], errno);
            }
        }
        // Descriptors 3 and up. A source inside that range would be overwritten by an earlier dup2: it moves above first.
        int extra[8];
        for (int i = 0; i < extraCount; ++i) {
            extra[i] = options.extraFds[std::size_t(i)];
            if (extra[i] != 3 + i && extra[i] < 3 + extraCount) {
                extra[i] = ::fcntl(extra[i], F_DUPFD_CLOEXEC, 3 + extraCount);
                if (extra[i] < 0)
                    childFail(report[1], errno);
            }
        }
        for (int i = 0; i < extraCount; ++i) {
            if (extra[i] == 3 + i) {
                const int flags = ::fcntl(extra[i], F_GETFD);
                if (flags >= 0)
                    ::fcntl(extra[i], F_SETFD, flags & ~FD_CLOEXEC);
            } else if (::dup2(extra[i], 3 + i) < 0) {
                childFail(report[1], errno);
            }
        }
        // Signals the parent ignored, handled or blocked (the runtime may) are back to their defaults: the handlers
        // first, then the mask, which blocks everything until here.
        for (int s = 1; s < 32; ++s)
            if (s != SIGKILL && s != SIGSTOP)
                ::signal(s, SIG_DFL);
        sigset_t none;
        sigemptyset(&none);
        ::sigprocmask(SIG_SETMASK, &none, nullptr);
        if (options.detached)
            ::setsid();
        if (options.controllingTty)
            ::ioctl(0, TIOCSCTTY, 0);
        if (options.gid >= 0 && ::setgid(gid_t(options.gid)) != 0)
            childFail(report[1], errno);
        if (options.uid >= 0 && ::setuid(uid_t(options.uid)) != 0)
            childFail(report[1], errno);
        if (!options.cwd.empty() && ::chdir(options.cwd.c_str()) != 0)
            childFail(report[1], errno);
        ::execve(program.c_str(), argv.data(), envp.data());
        childFail(report[1], errno);
    }

    // The parent.
    closeFd(report[1]);
    int childError = 0;
    for (;;) {
        const ssize_t n = ::read(report[0], &childError, sizeof childError);
        if (n < 0 && errno == EINTR)
            continue;
        if (n != sizeof childError)
            childError = 0;  // the pipe closed on exec: the child runs
        break;
    }
    closeFd(report[0]);
    if (childError) {
        int status;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        cleanup();
        return childError;
    }
    out.pid = int(pid);
    if (pipes[0][1] >= 0) {
        out.stdinFd = pipes[0][1];
        pipes[0][1] = -1;
        setNonBlocking(out.stdinFd);
    }
    if (pipes[1][0] >= 0) {
        out.stdoutFd = pipes[1][0];
        pipes[1][0] = -1;
        setNonBlocking(out.stdoutFd);
    }
    if (pipes[2][0] >= 0) {
        out.stderrFd = pipes[2][0];
        pipes[2][0] = -1;
        setNonBlocking(out.stderrFd);
    }
    cleanup();
#if defined(__linux__) && defined(SYS_pidfd_open)
    out.pidFd = int(::syscall(SYS_pidfd_open, pid, 0));
    if (out.pidFd >= 0)
        ::fcntl(out.pidFd, F_SETFD, FD_CLOEXEC);
#elif defined(__APPLE__)
    // The pidfd of macOS: a queue that holds the child's exit. It reads as ready when the child has exited. The
    // system refuses the filter when the child has exited already: then there is no descriptor.
    out.pidFd = ::kqueue();
    if (out.pidFd >= 0) {
        struct kevent ev;
        EV_SET(&ev, pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
        if (::kevent(out.pidFd, &ev, 1, nullptr, 0, nullptr) != 0) {
            ::close(out.pidFd);
            out.pidFd = -1;
        } else {
            ::fcntl(out.pidFd, F_SETFD, FD_CLOEXEC);
        }
    }
#endif
    return 0;
}

int waitChild(int pid, bool block, ChildStatus& status)
{
    int raw = 0;
    for (;;) {
        const pid_t r = ::waitpid(pid_t(pid), &raw, block ? 0 : WNOHANG);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return errno;
        }
        if (r == 0) {
            status.exited = false;
            return 0;
        }
        break;
    }
    status.exited = true;
    if (WIFEXITED(raw)) {
        status.exitCode = WEXITSTATUS(raw);
        status.signal = 0;
    } else if (WIFSIGNALED(raw)) {
        status.exitCode = -1;
        status.signal = WTERMSIG(raw);
    }
    return 0;
}

int runChild(const SpawnOptions& options, std::string_view input, std::chrono::milliseconds timeout,
             std::size_t maxBuffer, int killSignal, RunResult& out)
{
    out = RunResult{};
    SpawnResult child;
    if (int e = spawnChild(options, child))
        return e;
    closeFd(child.pidFd);
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::size_t written = 0;
    if (child.stdinFd >= 0 && input.empty())
        closeFd(child.stdinFd);
    bool killed = false;
    char buffer[65536];
    while (child.stdinFd >= 0 || child.stdoutFd >= 0 || child.stderrFd >= 0) {
        pollfd fds[3];
        int n = 0;
        if (child.stdinFd >= 0)
            fds[n++] = pollfd{child.stdinFd, POLLOUT, 0};
        if (child.stdoutFd >= 0)
            fds[n++] = pollfd{child.stdoutFd, POLLIN, 0};
        if (child.stderrFd >= 0)
            fds[n++] = pollfd{child.stderrFd, POLLIN, 0};
        int wait = -1;
        if (timeout.count() > 0) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            wait = left.count() > 0 ? int(left.count()) : 0;
        }
        const int r = ::poll(fds, nfds_t(n), wait);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0) {
            out.timedOut = true;
            ::kill(pid_t(child.pid), killSignal);
            killed = true;
            break;
        }
        for (int i = 0; i < n; ++i) {
            if (!fds[i].revents)
                continue;
            if (fds[i].fd == child.stdinFd) {
                const ssize_t w = ::write(child.stdinFd, input.data() + written, input.size() - written);
                if (w > 0)
                    written += std::size_t(w);
                if ((w < 0 && errno != EAGAIN && errno != EINTR) || written == input.size())
                    closeFd(child.stdinFd);
                continue;
            }
            const bool isOut = fds[i].fd == child.stdoutFd;
            const ssize_t got = ::read(fds[i].fd, buffer, sizeof buffer);
            if (got > 0) {
                std::string& sink = isOut ? out.out : out.err;
                sink.append(buffer, std::size_t(got));
                if (maxBuffer && sink.size() > maxBuffer) {
                    sink.resize(maxBuffer);
                    out.overflow = true;
                    ::kill(pid_t(child.pid), killSignal);
                    killed = true;
                }
            } else if (got == 0 || (errno != EAGAIN && errno != EINTR)) {
                closeFd(isOut ? child.stdoutFd : child.stderrFd);
            }
        }
        if (killed)
            break;
    }
    closeFd(child.stdinFd);
    closeFd(child.stdoutFd);
    closeFd(child.stderrFd);
    return waitChild(child.pid, true, out.status);
}

}  // namespace sys
