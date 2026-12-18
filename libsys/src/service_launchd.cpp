// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sys/service.hpp on macOS: a service is a launch agent of the user who installs it. Its file is
// ~/Library/LaunchAgents/<name>.plist, and launchctl loads it into the user's GUI domain (gui/<uid>). The service runs
// while the user is logged in. With autoStart it starts at each login. start() loads the agent and starts the program,
// stop() unloads it (launchd sends SIGTERM), so a stopped service stays stopped until start() or the next login.

#include <mach-o/dyld.h>
#include <pwd.h>
#include <signal.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "base/status.hpp"
#include "sys/child.hpp"
#include "sys/fs.hpp"
#include "sys/service.hpp"

namespace sys::service {

namespace {

using base::Code;
using base::Error;

bool validName(const std::string& name) {
    if (name.empty() || name.size() > 200)
        return false;
    return std::all_of(name.begin(), name.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
    });
}

std::string homeDirectory() {
    if (const char* home = std::getenv("HOME"); home && *home)
        return home;
    const passwd* user = ::getpwuid(::getuid());
    return user && user->pw_dir ? user->pw_dir : "";
}

std::string agentFile(const std::string& name) { return homeDirectory() + "/Library/LaunchAgents/" + name + ".plist"; }
std::string domain() { return "gui/" + std::to_string(::getuid()); }
std::string target(const std::string& name) { return domain() + "/" + name; }

bool installed(const std::string& name) {
    sys::fs::Stat info;
    return validName(name) && sys::fs::stat(agentFile(name).c_str(), info) == 0;
}

void requireInstalled(const std::string& name) {
    if (!installed(name))
        throw Error(Code::NotFound, "service " + name + " is not installed");
}

struct Launchctl {
    int code = -1;
    std::string output;  // stdout, then stderr
};

Launchctl launchctl(std::vector<std::string> arguments) {
    sys::SpawnOptions options;
    options.argv = {"/bin/launchctl"};
    options.argv.insert(options.argv.end(), arguments.begin(), arguments.end());
    options.stdio[0] = sys::SpawnOptions::Stdio::Ignore;
    options.stdio[1] = sys::SpawnOptions::Stdio::Pipe;
    options.stdio[2] = sys::SpawnOptions::Stdio::Pipe;
    sys::RunResult result;
    if (const int error = sys::runChild(options, {}, std::chrono::seconds(60), 1u << 20, SIGKILL, result); error != 0)
        throw Error(Code::Internal, "cannot run launchctl", static_cast<uint32_t>(error));
    return {result.status.exited ? result.status.exitCode : -1, result.out + result.err};
}

// The last line of launchctl's words, for an error message.
std::string reason(const Launchctl& run) {
    std::string text = run.output;
    while (!text.empty() && (text.back() == '\n' || text.back() == ' '))
        text.pop_back();
    const size_t line = text.rfind('\n');
    return line == std::string::npos ? text : text.substr(line + 1);
}

// "key = value" at the top level of launchctl print's output (one tab in), or "" when it is not there.
std::string printed(const std::string& output, const std::string& key) {
    const std::string start = "\n\t" + key + " = ";
    const size_t at = output.find(start);
    if (at == std::string::npos)
        return {};
    const size_t from = at + start.size();
    return output.substr(from, output.find('\n', from) - from);
}

struct Job {
    bool loaded = false;
    std::string state;  // "running", "not running", "spawn scheduled", ...
    long runs = 0;
    std::string lastExit;
};

Job job(const std::string& name) {
    const Launchctl run = launchctl({"print", target(name)});
    Job out;
    if (run.code != 0)
        return out;  // not loaded
    out.loaded = true;
    out.state = printed(run.output, "state");
    out.runs = std::atol(printed(run.output, "runs").c_str());
    out.lastExit = printed(run.output, "last exit code");
    return out;
}

std::string escapeXml(const std::string& text) {
    std::string out;
    for (const char c : text) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            default: out += c;
        }
    }
    return out;
}

std::string agentPlist(const Spec& spec) {
    const auto string = [](const std::string& text) { return "<string>" + escapeXml(text) + "</string>"; };
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\">\n<dict>\n";
    xml += "\t<key>Label</key>" + string(spec.name) + "\n";
    xml += "\t<key>ProgramArguments</key>\n\t<array>\n";
    xml += "\t\t" + string(spec.executable.empty() ? executablePath() : spec.executable) + "\n";
    for (const std::string& argument : spec.arguments)
        xml += "\t\t" + string(argument) + "\n";
    xml += "\t</array>\n";
    xml += std::string("\t<key>RunAtLoad</key>") + (spec.autoStart ? "<true/>" : "<false/>") + "\n";
    // A crash restarts the program (after launchd's 10 s throttle). An exit, with any code, does not: the stop of a person
    // stays a stop. (KeepAlive's SuccessfulExit would also start the program at every load.)
    if (spec.restartOnFailure)
        xml += "\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>Crashed</key><true/>\n\t</dict>\n";
    if (!spec.environment.empty()) {
        xml += "\t<key>EnvironmentVariables</key>\n\t<dict>\n";
        for (const std::string& entry : spec.environment) {
            const size_t equals = entry.find('=');
            if (equals == std::string::npos || equals == 0)
                throw Error(Code::InvalidArgument, "an environment entry is NAME=value: " + entry);
            xml += "\t\t<key>" + escapeXml(entry.substr(0, equals)) + "</key>" + string(entry.substr(equals + 1)) + "\n";
        }
        xml += "\t</dict>\n";
    }
    if (!spec.description.empty())
        xml += "\t<key>Comment</key>" + string(spec.description) + "\n";
    return xml + "</dict>\n</plist>\n";
}

// Waits until the job leaves launchd, or the time runs out. True when it has.
bool waitUnloaded(const std::string& name, std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (job(name).loaded) {
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return true;
}

}  // namespace

bool isElevated() noexcept { return ::geteuid() == 0; }

std::string executablePath() {
    uint32_t size = 0;
    ::_NSGetExecutablePath(nullptr, &size);
    std::string path(size, '\0');
    if (::_NSGetExecutablePath(path.data(), &size) != 0)
        return {};
    path.resize(path.find('\0'));
    std::string real;
    return sys::fs::realPath(path.c_str(), real) == 0 ? real : path;
}

void install(const Spec& spec) {
    if (!validName(spec.name))
        throw Error(Code::InvalidArgument, "a service name is letters, digits, '-', '_' and '.'");
    if (!spec.account.empty())
        throw Error(Code::InvalidArgument, "a launch agent runs as the user who installs it: leave the account empty");
    const std::string file = agentFile(spec.name);
    if (installed(spec.name))
        throw Error(Code::AlreadyExists, "service " + spec.name + " is installed");
    const std::string xml = agentPlist(spec);
    for (const std::string& directory : spec.privateDirectories)
        if (const int error = sys::fs::makeDirectory(directory.c_str(), 0700, true); error != 0)
            throw Error(Code::Internal, "cannot make " + directory, static_cast<uint32_t>(error));
    const std::string folder = file.substr(0, file.rfind('/'));
    if (const int error = sys::fs::makeDirectory(folder.c_str(), 0755, true); error != 0)
        throw Error(Code::Internal, "cannot make " + folder, static_cast<uint32_t>(error));
    // A new file under another name, then renamed: launchd never sees half a file.
    const std::string temporary = file + ".tmp";
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        out << xml;
        if (!out.flush())
            throw Error(Code::Internal, "cannot write " + temporary);
    }
    if (const int error = sys::fs::rename(temporary.c_str(), file.c_str()); error != 0) {
        sys::fs::unlink(temporary.c_str());
        throw Error(Code::Internal, "cannot write " + file, static_cast<uint32_t>(error));
    }
}

void remove(const std::string& name) {
    requireInstalled(name);
    if (job(name).loaded) {
        launchctl({"bootout", target(name)});
        if (!waitUnloaded(name, std::chrono::seconds(30)))
            throw Error(Code::DeadlineExceeded, "service " + name + " did not stop in time");
    }
    if (const int error = sys::fs::unlink(agentFile(name).c_str()); error != 0)
        throw Error(Code::Internal, "cannot delete " + agentFile(name), static_cast<uint32_t>(error));
}

void start(const std::string& name, std::chrono::milliseconds timeout) {
    requireInstalled(name);
    Job before = job(name);
    if (!before.loaded) {
        const Launchctl run = launchctl({"bootstrap", domain(), agentFile(name)});
        if (run.code != 0)
            throw Error(Code::Internal, "launchctl bootstrap: " + reason(run), static_cast<uint32_t>(run.code));
        before = job(name);  // RunAtLoad may have started it already
    }
    if (before.state != "running") {
        const Launchctl run = launchctl({"kickstart", target(name)});
        if (run.code != 0)
            throw Error(Code::Internal, "launchctl kickstart: " + reason(run), static_cast<uint32_t>(run.code));
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        const Job now = job(name);
        if (now.state == "running")
            return;
        // It ran, and ended: a start that will not get there.
        if (now.loaded && now.runs > before.runs && now.state == "not running")
            throw Error(Code::Internal, "the service stopped while starting (last exit code " + now.lastExit + ")");
        if (std::chrono::steady_clock::now() >= deadline)
            throw Error(Code::DeadlineExceeded, "the service did not start in time");
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

void stop(const std::string& name, std::chrono::milliseconds timeout) {
    requireInstalled(name);
    if (!job(name).loaded)
        return;
    const Launchctl run = launchctl({"bootout", target(name)});
    if (!waitUnloaded(name, timeout))
        throw Error(Code::DeadlineExceeded, run.code == 0 ? "the service did not stop in time" : "launchctl bootout: " + reason(run));
}

State state(const std::string& name) {
    if (!installed(name))
        return State::NotInstalled;
    const Job now = job(name);
    if (!now.loaded || now.state == "not running")
        return State::Stopped;
    if (now.state == "running")
        return State::Running;
    if (now.state == "spawn scheduled" || now.state == "spawning" || now.state == "xpcproxy")
        return State::Starting;
    if (now.state == "exiting")
        return State::Stopping;
    return State::Unknown;
}

}  // namespace sys::service
