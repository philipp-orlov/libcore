// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sys::spawnChild and sys::runChild: pipes, environment, directory, exit codes, signals, timeouts.
#if defined(_WIN32)
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
#else
#include <poll.h>
#include <unistd.h>
#endif
#include <signal.h>

#include <cerrno>
#include <string>

#include "mini_test.hpp"
#include "sys/child.hpp"

#if !defined(_WIN32)
namespace {

sys::SpawnOptions shell(const std::string& script)
{
    sys::SpawnOptions o;
    o.argv = {"sh", "-c", script};
    o.stdio[0] = o.stdio[1] = o.stdio[2] = sys::SpawnOptions::Stdio::Pipe;
    return o;
}

}  // namespace
#endif

#if defined(_WIN32)

namespace {

sys::SpawnOptions shell(const std::string& script)
{
    sys::SpawnOptions o;
    o.argv = {"cmd.exe", "/d", "/s", "/c", "\"" + script + "\""};
    o.verbatimArguments = true;
    o.stdio[0] = o.stdio[1] = o.stdio[2] = sys::SpawnOptions::Stdio::Pipe;
    return o;
}

}  // namespace

TEST(runCollectsOutputAndExitCode)
{
    sys::RunResult r;
    CHECK_EQ(sys::runChild(shell("echo out& echo err>&2& exit 3"), {}, std::chrono::milliseconds(0), 0, SIGTERM, r), 0);
    CHECK_EQ(r.out, std::string("out\r\n"));
    CHECK_EQ(r.err, std::string("err\r\n"));
    CHECK(r.status.exited);
    CHECK_EQ(r.status.exitCode, 3);
}

TEST(runFeedsLargeInputWithoutDeadlock)
{
    std::string big;
    for (int i = 0; i < 100000; ++i)
        big += "0123456789012345678901234567890123456789012345678901234567890123456789012345678\r\n";
    sys::SpawnOptions o = shell("findstr \"^\"");
    sys::RunResult r;
    CHECK_EQ(sys::runChild(o, big, std::chrono::milliseconds(0), 0, SIGTERM, r), 0);
    CHECK_EQ(r.out.size(), big.size());
    CHECK_EQ(r.status.exitCode, 0);
}

TEST(environmentAndDirectory)
{
    sys::SpawnOptions o = shell("echo %FOO%:%CD%");
    o.env = {"FOO=bar"};
    o.cwd = "C:\\Windows";
    sys::RunResult r;
    CHECK_EQ(sys::runChild(o, {}, std::chrono::milliseconds(0), 0, SIGTERM, r), 0);
    CHECK_EQ(r.out, std::string("bar:C:\\Windows\r\n"));
    o = shell("echo [%HOMEDRIVE%]");
    o.file = "C:\\Windows\\System32\\cmd.exe";
    o.inheritEnv = false;
    o.env = {"SystemRoot=C:\\Windows"};
    CHECK_EQ(sys::runChild(o, {}, std::chrono::milliseconds(0), 0, SIGTERM, r), 0);
    CHECK_EQ(r.out, std::string("[%HOMEDRIVE%]\r\n"));   // cmd.exe leaves the name of a variable that is not set
}

TEST(missingProgramIsENOENT)
{
    sys::SpawnOptions o;
    o.argv = {"no-such-program-pechka"};
    sys::SpawnResult s;
    CHECK_EQ(sys::spawnChild(o, s), ENOENT);
    o.argv = {"C:\\no\\such\\path"};
    CHECK_EQ(sys::spawnChild(o, s), ENOENT);
    o.argv = {"cmd.exe"};
    o.cwd = "C:\\no\\such\\dir";
    CHECK(sys::spawnChild(o, s) != 0);
}

TEST(timeoutKillsAndSignalIsReported)
{
    sys::SpawnOptions o;
    o.argv = {"ping", "-n", "30", "127.0.0.1"};
    o.stdio[0] = o.stdio[1] = o.stdio[2] = sys::SpawnOptions::Stdio::Pipe;
    sys::RunResult r;
    CHECK_EQ(sys::runChild(o, {}, std::chrono::milliseconds(50), 0, SIGTERM, r), 0);
    CHECK(r.timedOut);
    CHECK_EQ(r.status.signal, SIGTERM);
    CHECK_EQ(sys::runChild(o, {}, std::chrono::milliseconds(0), 20, SIGTERM, r), 0);
    CHECK(r.overflow);
    CHECK_EQ(r.out.size(), std::size_t(20));
    CHECK_EQ(r.status.signal, SIGTERM);
}

TEST(theProcessHandleIsSignaledAtExit)
{
    sys::SpawnResult s;
    CHECK_EQ(sys::spawnChild(shell("exit 5"), s), 0);
    CHECK(s.pid > 0);
    CHECK_EQ(::WaitForSingleObject(sys::childHandle(s.pid), 5000), WAIT_OBJECT_0);
    sys::ChildStatus st;
    CHECK_EQ(sys::waitChild(s.pid, true, st), 0);
    CHECK(st.exited);
    CHECK_EQ(st.exitCode, 5);
    for (int fd : {s.stdinFd, s.stdoutFd, s.stderrFd})
        if (fd >= 0)
            ::_close(fd);
}

#else

TEST(runCollectsOutputAndExitCode)
{
    sys::RunResult r;
    CHECK_EQ(sys::runChild(shell("echo out; echo err >&2; exit 3"), {}, std::chrono::milliseconds(0), 0, SIGTERM, r), 0);
    CHECK_EQ(r.out, std::string("out\n"));
    CHECK_EQ(r.err, std::string("err\n"));
    CHECK(r.status.exited);
    CHECK_EQ(r.status.exitCode, 3);
}

TEST(runFeedsLargeInputWithoutDeadlock)
{
    std::string big(10 << 20, 'x');
    sys::RunResult r;
    CHECK_EQ(sys::runChild(shell("cat"), big, std::chrono::milliseconds(0), 0, SIGTERM, r), 0);
    CHECK_EQ(r.out.size(), big.size());
    CHECK_EQ(r.status.exitCode, 0);
}

TEST(environmentAndDirectory)
{
    sys::SpawnOptions o = shell("echo $FOO:$(pwd)");
    o.env = {"FOO=bar"};
    o.cwd = "/usr";   // (not /tmp: that is a link on macOS)
    sys::RunResult r;
    CHECK_EQ(sys::runChild(o, {}, std::chrono::milliseconds(0), 0, SIGTERM, r), 0);
    CHECK_EQ(r.out, std::string("bar:/usr\n"));
    o.inheritEnv = false;
    o.env = {"PATH=/usr/bin:/bin"};
    o.argv = {"sh", "-c", "echo [$HOME]"};
    CHECK_EQ(sys::runChild(o, {}, std::chrono::milliseconds(0), 0, SIGTERM, r), 0);
    CHECK_EQ(r.out, std::string("[]\n"));
}

TEST(missingProgramIsENOENT)
{
    sys::SpawnOptions o;
    o.argv = {"no-such-program-pechka"};
    sys::SpawnResult s;
    CHECK_EQ(sys::spawnChild(o, s), ENOENT);
    o.argv = {"/no/such/path"};
    CHECK_EQ(sys::spawnChild(o, s), ENOENT);
    o.argv = {"sh"};
    o.cwd = "/no/such/dir";
    CHECK_EQ(sys::spawnChild(o, s), ENOENT);
}

TEST(timeoutKillsAndSignalIsReported)
{
    sys::RunResult r;
    CHECK_EQ(sys::runChild(shell("sleep 5"), {}, std::chrono::milliseconds(50), 0, SIGTERM, r), 0);
    CHECK(r.timedOut);
    CHECK_EQ(r.status.signal, SIGTERM);
    CHECK_EQ(sys::runChild(shell("yes"), {}, std::chrono::milliseconds(0), 1000, SIGKILL, r), 0);
    CHECK(r.overflow);
    CHECK_EQ(r.out.size(), std::size_t(1000));
    CHECK_EQ(r.status.signal, SIGKILL);
}

TEST(pidfdBecomesReadableAtExit)
{
    sys::SpawnResult s;
    CHECK_EQ(sys::spawnChild(shell("exit 5"), s), 0);
    CHECK(s.pid > 0);
    if (s.pidFd >= 0) {
        pollfd p{s.pidFd, POLLIN, 0};
        CHECK_EQ(::poll(&p, 1, 5000), 1);
        ::close(s.pidFd);
    }
    sys::ChildStatus st;
    CHECK_EQ(sys::waitChild(s.pid, true, st), 0);
    CHECK(st.exited);
    CHECK_EQ(st.exitCode, 5);
    for (int fd : {s.stdinFd, s.stdoutFd, s.stderrFd})
        if (fd >= 0)
            ::close(fd);
}

#endif

int main() { return tst::runAll("child"); }
