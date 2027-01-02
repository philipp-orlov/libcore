// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "sys/vm.hpp"

#include <atomic>
#include <cerrno>
#include <cstdint>

#ifdef _WIN32
// NOT BUILT OR RUN on this machine: the Windows implementations are at the end of this file.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

#include "base/status.hpp"
#include "sys/errno.hpp"

namespace sys {

#ifndef _WIN32
std::size_t pageSize() noexcept {
    static const std::size_t size = [] {
        const long v = ::sysconf(_SC_PAGESIZE);
        return v > 0 ? static_cast<std::size_t>(v) : std::size_t{4096};
    }();
    return size;
}

std::size_t roundUpToPage(std::size_t bytes) noexcept {
    const std::size_t p = pageSize();
    return (bytes + p - 1) & ~(p - 1);
}

namespace {

// The ceiling (0: none) and the cursor that walks down the window [ceiling/4, ceiling/2). The window is far from where
// the kernel places the executable, the libraries, the stack and its own top-down mappings, on x86-64 (stack near 2^47)
// and on aarch64 (executable at 0xaaaa..., mappings from 2^48 down).
std::atomic<std::uint64_t> g_ceiling{0};
std::atomic<std::uint64_t> g_cursor{0};

// Maps below the ceiling, or returns MAP_FAILED. Tries each slot of the window once per lap of the cursor; a slot that
// is taken is skipped, a slot that was freed is found again after the cursor wraps.
void* mapBelowCeiling(std::uint64_t ceiling, std::size_t rounded) noexcept {
    const std::uint64_t top = ceiling / 2, floor = ceiling / 4;
    if (rounded >= top - floor)
        return MAP_FAILED;
    const std::uint64_t step = (rounded + 0xFFFFF) & ~std::uint64_t{0xFFFFF};  // 1 MiB granularity keeps slots tidy
    for (unsigned attempt = 0; attempt < 4096; ++attempt) {
        std::uint64_t cur = g_cursor.load(std::memory_order_relaxed);
        std::uint64_t addr;
        for (;;) {
            const std::uint64_t base = (cur == 0 || cur > top || cur < floor + step) ? top : cur;
            addr = base - step;
            if (g_cursor.compare_exchange_weak(cur, addr, std::memory_order_relaxed))
                break;
        }
#ifdef MAP_FIXED_NOREPLACE
        void* p = ::mmap(reinterpret_cast<void*>(addr), rounded, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
#else
        void* p = ::mmap(reinterpret_cast<void*>(addr), rounded, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#endif
        if (p == MAP_FAILED)
            continue;
        if (reinterpret_cast<std::uint64_t>(p) + rounded <= ceiling)
            return p;
        ::munmap(p, rounded);  // an old kernel ignored the hint
    }
    return MAP_FAILED;
}

}  // namespace

void vmSetAddressCeiling(std::uint64_t ceiling) noexcept {
    g_cursor.store(0, std::memory_order_relaxed);
    g_ceiling.store(ceiling, std::memory_order_release);
}

VmRegion tryVmMap(std::size_t bytes) noexcept {
    if (bytes == 0)
        return {};
    const std::size_t rounded = roundUpToPage(bytes);
    if (rounded < bytes)
        return {};  // overflow
    if (const std::uint64_t ceiling = g_ceiling.load(std::memory_order_acquire)) {
        void* q = mapBelowCeiling(ceiling, rounded);
        if (q != MAP_FAILED)
            return {q, rounded};
        // The window is full or fragmented: let the kernel place it, and whoever set the ceiling checks the address.
    }
    void* p = ::mmap(nullptr, rounded, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return {};
    return {p, rounded};
}

VmRegion vmMap(std::size_t bytes) {
    VmRegion r = tryVmMap(bytes);
    if (!r.base && bytes != 0) {
        const int e = errno;
        throw base::Error(base::Code::ResourceExhausted, errnoMessage("mmap", e), static_cast<std::uint32_t>(e));
    }
    return r;
}

VmRegion tryVmMapAligned(std::size_t bytes, std::size_t alignment) noexcept {
    if (bytes == 0)
        return {};
    const std::size_t page = pageSize();
    if (alignment <= page)
        return tryVmMap(bytes);
    const std::size_t want = roundUpToPage(bytes);
    if (want + alignment < want)
        return {};
    // A mapping often lands aligned as it is: next to the one before it of the same size, or in a slot of the window
    // below the ceiling. One call then, and nothing to trim.
    if (const VmRegion plain = tryVmMap(want); plain.base) {
        if ((reinterpret_cast<std::uintptr_t>(plain.base) & (alignment - 1)) == 0)
            return plain;
        ::munmap(plain.base, plain.bytes);
    }
    VmRegion over = tryVmMap(want + alignment);
    if (!over.base)
        return {};
    const auto start = reinterpret_cast<std::uintptr_t>(over.base);
    const std::uintptr_t aligned = (start + alignment - 1) & ~(alignment - 1);
    const std::size_t head = aligned - start;
    const std::size_t tail = over.bytes - head - want;
    if (head)
        ::munmap(over.base, head);
    if (tail)
        ::munmap(reinterpret_cast<void*>(aligned + want), tail);
    return {reinterpret_cast<void*>(aligned), want};
}

VmRegion vmMapAligned(std::size_t bytes, std::size_t alignment) {
    VmRegion r = tryVmMapAligned(bytes, alignment);
    if (!r.base && bytes != 0)
        throw base::Error(base::Code::ResourceExhausted, "aligned mmap failed", static_cast<std::uint32_t>(ENOMEM));
    return r;
}

void vmUnmap(void* base, std::size_t bytes) noexcept {
    if (base)
        ::munmap(base, bytes);
}

void vmUnmap(VmRegion region) noexcept { vmUnmap(region.base, region.bytes); }

void vmDiscard(void* p, std::size_t bytes) noexcept {
    // Whole system pages inside the range only: madvise() refuses an unaligned start, and widening the range would
    // throw away the bytes of neighbours that share the partial pages.
    const std::uintptr_t sp = pageSize();
    const auto at = reinterpret_cast<std::uintptr_t>(p);
    const std::uintptr_t first = (at + sp - 1) & ~(sp - 1);
    const std::uintptr_t last = (at + bytes) & ~(sp - 1);
    if (last <= first)
        return;
#if defined(__APPLE__)
    // MADV_DONTNEED of macOS keeps the pages. MADV_FREE_REUSABLE gives them back and takes them out of the process's
    // footprint at once; it holds for private anonymous memory only, so the other kinds get MADV_DONTNEED.
    if (::madvise(reinterpret_cast<void*>(first), last - first, MADV_FREE_REUSABLE) == 0)
        return;
#endif
    (void)::madvise(reinterpret_cast<void*>(first), last - first, MADV_DONTNEED);
}

// (An untouched page costs nothing on these systems.)
VmRegion vmMapSparse(std::size_t bytes) { return vmMap(bytes); }
void vmUnmapSparse(VmRegion region) noexcept { vmUnmap(region); }

VmRegion vmReserve(std::size_t bytes) {
    const std::size_t rounded = roundUpToPage(bytes);
    void* p = ::mmap(nullptr, rounded, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) {
        const int e = errno;
        throw base::Error(base::Code::ResourceExhausted, errnoMessage("mmap(reserve)", e), static_cast<std::uint32_t>(e));
    }
    return {p, rounded};
}

void vmCommit(void* p, std::size_t bytes) {
    if (::mprotect(p, roundUpToPage(bytes), PROT_READ | PROT_WRITE) != 0) {
        const int e = errno;
        throw base::Error(base::Code::ResourceExhausted, errnoMessage("mprotect(commit)", e), static_cast<std::uint32_t>(e));
    }
}

void vmAdviseHuge(void* p, std::size_t bytes) noexcept {
#ifdef MADV_HUGEPAGE
    (void)::madvise(p, bytes, MADV_HUGEPAGE);
#else
    (void)p;
    (void)bytes;
#endif
}

void vmAdviseNoHuge(void* p, std::size_t bytes) noexcept {
#ifdef MADV_NOHUGEPAGE
    (void)::madvise(p, bytes, MADV_NOHUGEPAGE);
#else
    (void)p;
    (void)bytes;
#endif
}

void vmPrefault(void* p, std::size_t bytes) noexcept {
    if (!p || !bytes)
        return;
#if defined(__linux__)
#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE 23
#endif
    const std::uintptr_t page = pageSize();
    const std::uintptr_t begin = reinterpret_cast<std::uintptr_t>(p) & ~(page - 1);
    const std::uintptr_t end = reinterpret_cast<std::uintptr_t>(p) + bytes;
    if (::madvise(reinterpret_cast<void*>(begin), end - begin, MADV_POPULATE_WRITE) == 0)
        return;
#endif
    auto* bytesOut = static_cast<std::uint8_t*>(p);
    const std::size_t page = pageSize();
    for (std::size_t off = 0; off < bytes; off += page)
        __atomic_fetch_or(bytesOut + off, std::uint8_t{0}, __ATOMIC_RELAXED);
    __atomic_fetch_or(bytesOut + (bytes - 1), std::uint8_t{0}, __ATOMIC_RELAXED);
}

bool vmLock(void* p, std::size_t bytes) noexcept { return ::mlock(p, bytes) == 0; }
void vmUnlock(void* p, std::size_t bytes) noexcept { (void)::munlock(p, bytes); }

bool vmProtectExecutable(void* p, std::size_t bytes) noexcept {
    if (::mprotect(p, bytes, PROT_READ | PROT_EXEC) != 0)
        return false;
#if defined(__GNUC__)
    // arm64 has separate instruction and data caches; on x86 the builtin compiles to nothing.
    __builtin___clear_cache(static_cast<char*>(p), static_cast<char*>(p) + bytes);
#endif
    return true;
}

bool vmProtectWritable(void* p, std::size_t bytes) noexcept {
    return ::mprotect(p, bytes, PROT_READ | PROT_WRITE) == 0;
}

#else  // ---- Windows ----

// No effect on Windows (not built or run): user addresses there are below 2^47 already.
void vmSetAddressCeiling(std::uint64_t) noexcept {}

std::size_t pageSize() noexcept {
    static const std::size_t size = [] { SYSTEM_INFO si; ::GetSystemInfo(&si); return static_cast<std::size_t>(si.dwPageSize ? si.dwPageSize : 4096); }();
    return size;
}
std::size_t roundUpToPage(std::size_t bytes) noexcept { const std::size_t p = pageSize(); return (bytes + p - 1) & ~(p - 1); }

VmRegion tryVmMap(std::size_t bytes) noexcept {
    if (bytes == 0) return {};
    const std::size_t rounded = roundUpToPage(bytes);
    void* p = ::VirtualAlloc(nullptr, rounded, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    return p ? VmRegion{p, rounded} : VmRegion{};
}
VmRegion vmMap(std::size_t bytes) {
    VmRegion r = tryVmMap(bytes);
    if (!r.base && bytes != 0)
        throw base::Error(base::Code::ResourceExhausted, "VirtualAlloc failed", static_cast<std::uint32_t>(::GetLastError()));
    return r;
}
VmRegion tryVmMapAligned(std::size_t bytes, std::size_t alignment) noexcept {
    if (bytes == 0) return {};
    const std::size_t want = roundUpToPage(bytes);
    if (alignment <= 65536) return tryVmMap(bytes);   // VirtualAlloc already aligns to the 64 KiB allocation granularity
    // Reserve a larger range to find an aligned address, release it, and map exactly there (retry on a race).
    for (int attempt = 0; attempt < 8; ++attempt) {
        void* probe = ::VirtualAlloc(nullptr, want + alignment, MEM_RESERVE, PAGE_NOACCESS);
        if (!probe) return {};
        const auto start = reinterpret_cast<std::uintptr_t>(probe);
        const std::uintptr_t aligned = (start + alignment - 1) & ~(alignment - 1);
        ::VirtualFree(probe, 0, MEM_RELEASE);
        void* p = ::VirtualAlloc(reinterpret_cast<void*>(aligned), want, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p) return {p, want};
    }
    return {};
}
VmRegion vmMapAligned(std::size_t bytes, std::size_t alignment) {
    VmRegion r = tryVmMapAligned(bytes, alignment);
    if (!r.base && bytes != 0)
        throw base::Error(base::Code::ResourceExhausted, "aligned VirtualAlloc failed");
    return r;
}
void vmUnmap(void* base, std::size_t bytes) noexcept {
    // The end of a mapping cannot be released alone: its pages go back, its addresses with the rest of the mapping.
    if (base && !::VirtualFree(base, 0, MEM_RELEASE))
        ::VirtualFree(base, bytes, MEM_DECOMMIT);
}
void vmUnmap(VmRegion region) noexcept { vmUnmap(region.base, region.bytes); }

namespace {
struct SparseRange {
    std::atomic<std::uintptr_t> base{0}, end{0};
};
SparseRange g_sparse[64];

// The first access to a part of a sparse mapping: the part gets its memory, and the access runs again.
LONG CALLBACK onSparseAccess(EXCEPTION_POINTERS* e) {
    const EXCEPTION_RECORD& r = *e->ExceptionRecord;
    if (r.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || r.NumberParameters < 2 || r.ExceptionInformation[0] > 1)
        return EXCEPTION_CONTINUE_SEARCH;
    const std::uintptr_t at = r.ExceptionInformation[1];
    for (const SparseRange& s : g_sparse) {
        const std::uintptr_t base = s.base.load(std::memory_order_acquire), end = s.end.load(std::memory_order_acquire);
        if (at < base || at >= end)
            continue;
        const std::uintptr_t from = at & ~std::uintptr_t{0xFFFF};   // (mappings start at a multiple of 64 KiB)
        const std::uintptr_t to = from + 0x10000 < end ? from + 0x10000 : end;
        return ::VirtualAlloc(reinterpret_cast<void*>(from), to - from, MEM_COMMIT, PAGE_READWRITE) ? EXCEPTION_CONTINUE_EXECUTION
                                                                                                    : EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
}  // namespace

VmRegion vmMapSparse(std::size_t bytes) {
    static const bool handled = ::AddVectoredExceptionHandler(1, onSparseAccess) != nullptr;
    if (!handled || bytes == 0)
        return vmMap(bytes);
    const VmRegion r = vmReserve(bytes);
    const auto base = reinterpret_cast<std::uintptr_t>(r.base);
    for (SparseRange& s : g_sparse) {
        std::uintptr_t none = 0;
        if (s.base.compare_exchange_strong(none, base, std::memory_order_acq_rel)) {
            s.end.store(base + r.bytes, std::memory_order_release);
            return r;
        }
    }
    vmCommit(r.base, r.bytes);   // no room in the table: an ordinary mapping
    return r;
}
void vmUnmapSparse(VmRegion region) noexcept {
    for (SparseRange& s : g_sparse)
        if (region.base && s.base.load(std::memory_order_acquire) == reinterpret_cast<std::uintptr_t>(region.base)) {
            s.end.store(0, std::memory_order_release);
            s.base.store(0, std::memory_order_release);
            break;
        }
    vmUnmap(region);
}

void vmDiscard(void* p, std::size_t bytes) noexcept {
    const std::uintptr_t sp = pageSize();
    const auto at = reinterpret_cast<std::uintptr_t>(p);
    const std::uintptr_t first = (at + sp - 1) & ~(sp - 1);
    const std::uintptr_t last = (at + bytes) & ~(sp - 1);
    if (last <= first) return;
    // Decommitted and committed again: the memory goes back at once, and the pages read as zero afterwards, as on
    // Linux (callers count on that: a heap that takes a discarded range again expects it clean). Only a range of a
    // VirtualAlloc mapping can be decommitted; for another, DiscardVirtualMemory (undefined bytes, resident no more),
    // else MEM_RESET (undefined bytes, resident until the system is short of memory).
    void* const start = reinterpret_cast<void*>(first);
    if (::VirtualFree(start, last - first, MEM_DECOMMIT) && ::VirtualAlloc(start, last - first, MEM_COMMIT, PAGE_READWRITE))
        return;
    if (::DiscardVirtualMemory(start, last - first) != ERROR_SUCCESS)
        (void)::VirtualAlloc(start, last - first, MEM_RESET, PAGE_READWRITE);
}
VmRegion vmReserve(std::size_t bytes) {
    const std::size_t rounded = roundUpToPage(bytes);
    void* p = ::VirtualAlloc(nullptr, rounded, MEM_RESERVE, PAGE_NOACCESS);
    if (!p) throw base::Error(base::Code::ResourceExhausted, "VirtualAlloc(reserve) failed", static_cast<std::uint32_t>(::GetLastError()));
    return {p, rounded};
}
void vmCommit(void* p, std::size_t bytes) {
    if (!::VirtualAlloc(p, roundUpToPage(bytes), MEM_COMMIT, PAGE_READWRITE))
        throw base::Error(base::Code::ResourceExhausted, "VirtualAlloc(commit) failed", static_cast<std::uint32_t>(::GetLastError()));
}
void vmAdviseHuge(void*, std::size_t) noexcept {}
void vmPrefault(void* p, std::size_t bytes) noexcept {
    if (!p || !bytes)
        return;
    const auto* bytesIn = static_cast<const volatile unsigned char*>(p);
    for (std::size_t off = 0; off < bytes; off += pageSize())
        (void)bytesIn[off];
    (void)bytesIn[bytes - 1];
}

void vmAdviseNoHuge(void*, std::size_t) noexcept {}
bool vmLock(void* p, std::size_t bytes) noexcept { return ::VirtualLock(p, bytes) != 0; }
void vmUnlock(void* p, std::size_t bytes) noexcept { (void)::VirtualUnlock(p, bytes); }

bool vmProtectExecutable(void* p, std::size_t bytes) noexcept {
    DWORD previous = 0;
    if (!VirtualProtect(p, bytes, PAGE_EXECUTE_READ, &previous))
        return false;
    FlushInstructionCache(GetCurrentProcess(), p, bytes);
    return true;
}

bool vmProtectWritable(void* p, std::size_t bytes) noexcept {
    DWORD previous = 0;
    return VirtualProtect(p, bytes, PAGE_READWRITE, &previous) != 0;
}

#endif

}  // namespace sys
