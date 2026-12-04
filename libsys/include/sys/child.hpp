// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Child processes with a pipe for each of stdin, stdout and stderr, an environment and a working directory of their
// own: what Node's child_process and Bun.spawn need. Errors are errno values (ENOENT: no such program). POSIX and
// Windows (child_windows.cpp).
//
// spawnChild starts the child and hands back non-blocking parent ends of the pipes and, on Linux, a pidfd that
// becomes readable when the child exits, for an event loop to watch. runChild runs a child to the end, feeding its
// stdin and gathering its output, with a timeout and a cap on the output (spawnSync, execSync).
#pragma once

#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace sys {

struct SpawnOptions
{
    enum class Stdio : unsigned char
    {
        Inherit,  ///< the parent's descriptor
        Pipe,     ///< a pipe; the parent's end is in SpawnResult
        Ignore,   ///< /dev/null
        Fd,       ///< `stdioFd[i]`
    };
    std::vector<std::string> argv;  ///< argv[0] names the program unless `file` is set
    std::string file;               ///< the program; empty: argv[0], looked up in PATH when it has no '/'
    /// "NAME=value" entries. With `inheritEnv`, they are added to (and override) the parent's environment; without,
    /// they are the whole of it.
    std::vector<std::string> env;
    bool inheritEnv = true;
    std::string cwd;  ///< empty: the parent's
    Stdio stdio[3] = {Stdio::Inherit, Stdio::Inherit, Stdio::Inherit};
    int stdioFd[3] = {-1, -1, -1};
    /// POSIX: descriptors that the child gets as 3, 4 and up, in this order (8 at most).
    std::vector<int> extraFds;
    bool detached = false;  ///< a new session (setsid): the child outlives a terminal's hangup of the parent
    bool controllingTty = false;  ///< POSIX, with `detached`: the terminal on the child's stdin controls its session
    bool verbatimArguments = false;  ///< Windows: the arguments joined by spaces as they are, not quoted (cmd.exe /s /c)
    bool mergeStderr = false;        ///< Windows: the child's stderr is its stdout, whatever stdio[2] says
    void* job = nullptr;             ///< Windows: a job object that the child is in from its first instruction
    /// Windows: a pseudo console (HPCON) that is the child's console. Its stdin, stdout and stderr are the console's:
    /// `stdio`, `detached` and `mergeStderr` do not apply.
    void* pseudoConsole = nullptr;
    int uid = -1, gid = -1;
};

struct SpawnResult
{
    int pid = -1;
    int stdinFd = -1, stdoutFd = -1, stderrFd = -1;  ///< the parent's ends of the pipes, non-blocking, close-on-exec
    int pidFd = -1;  ///< readable when the child has exited (Linux 5.3 and later), else -1
};

/// Start a child. 0, or the errno value of what failed (also the child's exec: ENOENT, EACCES).
int spawnChild(const SpawnOptions& options, SpawnResult& out);

/// The full path of `program`: itself when it has a '/', else the first executable file of that name in `path` (a
/// PATH value). Empty when there is none.
std::string findProgram(std::string_view program, std::string_view path);

struct ChildStatus
{
    bool exited = false;
    int exitCode = -1;  ///< when it exited
    int signal = 0;     ///< the signal that ended it, else 0
};

/// The status of child `pid` (waitpid). `block`: wait for it to end. 0 with `status.exited` false: still running.
int waitChild(int pid, bool block, ChildStatus& status);

struct RunResult
{
    ChildStatus status;
    std::string out, err;
    bool timedOut = false;   ///< killed with `killSignal` after the timeout
    bool overflow = false;   ///< killed with `killSignal` when out or err passed `maxBuffer`
};

#if defined(_WIN32)
/// The process handle of child `pid` until waitChild has seen it end (for a wait on it: RegisterWaitForSingleObject),
/// else null. On Windows the parent's pipe ends are overlapped, and there is no pidFd.
void* childHandle(int pid) noexcept;
/// Ends child `pid` (signal 0: only asks whether it runs); waitChild then reports `signal` as what ended it. 0 or an
/// errno value.
int killChild(int pid, int signal) noexcept;
#endif

/// Run a child to the end: `input` to its stdin (when piped), its stdout and stderr gathered (when piped).
/// `timeout` <= 0: none. `maxBuffer` 0: none.
int runChild(const SpawnOptions& options, std::string_view input, std::chrono::milliseconds timeout,
             std::size_t maxBuffer, int killSignal, RunResult& out);

}  // namespace sys
