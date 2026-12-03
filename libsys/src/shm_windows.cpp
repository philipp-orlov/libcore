// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// sys/shm.hpp on Windows: a section backed by the paging file. The system cannot change the size of such a section,
// so nobody can resize it under a mapping.
#include "sys/shm.hpp"

#include <windows.h>

#include "base/status.hpp"
#include "sys/errno.hpp"

namespace sys {

namespace {
[[noreturn]] void fail(base::Code code, const char* what, int e) {
    throw base::Error(code, e ? errnoMessage(what, e) : std::string(what), static_cast<std::uint32_t>(e));
}
}  // namespace

SharedMemory::SharedMemory(SharedMemory&& o) noexcept : section_(std::exchange(o.section_, nullptr)), data_(std::exchange(o.data_, nullptr)), size_(std::exchange(o.size_, 0)) {}

SharedMemory& SharedMemory::operator=(SharedMemory&& o) noexcept {
    if (this != &o) {
        unmap();
        section_ = std::exchange(o.section_, nullptr);
        data_ = std::exchange(o.data_, nullptr);
        size_ = std::exchange(o.size_, 0);
    }
    return *this;
}

void SharedMemory::unmap() noexcept {
    if (data_)
        ::UnmapViewOfFile(data_);
    if (section_)
        ::CloseHandle(section_);
    data_ = nullptr;
    size_ = 0;
    section_ = nullptr;
}

SharedMemory SharedMemory::create(const char*, std::size_t bytes) {
    if (bytes == 0)
        fail(base::Code::InvalidArgument, "empty shared memory", 0);
    const auto size = static_cast<std::uint64_t>(bytes);
    SharedMemory m;
    m.section_ = ::CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, static_cast<DWORD>(size >> 32),
                                      static_cast<DWORD>(size), nullptr);
    if (!m.section_)
        fail(base::Code::ResourceExhausted, "CreateFileMapping", errnoOfWin32(::GetLastError()));
    m.data_ = static_cast<std::uint8_t*>(::MapViewOfFile(m.section_, FILE_MAP_ALL_ACCESS, 0, 0, bytes));
    if (!m.data_)
        fail(base::Code::ResourceExhausted, "MapViewOfFile", errnoOfWin32(::GetLastError()));
    m.size_ = bytes;
    return m;
}

SharedMemory SharedMemory::adopt(void* section, std::size_t maxBytes) {
    if (!section || section == INVALID_HANDLE_VALUE)
        fail(base::Code::InvalidArgument, "no section", 0);
    SharedMemory m;
    m.section_ = section;   // owned from here: closed also when this throws
    m.data_ = static_cast<std::uint8_t*>(::MapViewOfFile(section, FILE_MAP_ALL_ACCESS, 0, 0, 0));
    if (!m.data_)
        fail(base::Code::InvalidArgument, "not a section that can be mapped", errnoOfWin32(::GetLastError()));
    MEMORY_BASIC_INFORMATION info{};
    ::VirtualQuery(m.data_, &info, sizeof info);
    m.size_ = info.RegionSize;   // whole pages
    if (m.size_ > maxBytes)
        fail(base::Code::OutOfRange, "shared memory is larger than allowed", 0);
    return m;
}

}  // namespace sys
