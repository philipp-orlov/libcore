// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// libhash: the non-cryptographic hashes runtimes expose (Bun.hash): wyhash (final 4), xxHash32, xxHash64, XXH3-64
// with a seed, MurmurHash3 x86_32, MurmurHash2 32-bit, MurmurHash64A, CityHash32 and CityHash64 (1.1), rapidhash.
// Each is one pass over the bytes, little-endian, no allocation; the values are those of the reference
// implementations (checked against Bun's in the test).
#pragma once

#include <cstddef>
#include <cstdint>

namespace hash {

std::uint64_t wyhash(const void* data, std::size_t size, std::uint64_t seed = 0) noexcept;
std::uint32_t xxhash32(const void* data, std::size_t size, std::uint32_t seed = 0) noexcept;
std::uint64_t xxhash64(const void* data, std::size_t size, std::uint64_t seed = 0) noexcept;
std::uint64_t xxh3_64(const void* data, std::size_t size, std::uint64_t seed = 0) noexcept;
std::uint32_t murmur3_32(const void* data, std::size_t size, std::uint32_t seed = 0) noexcept;
std::uint32_t murmur2_32(const void* data, std::size_t size, std::uint32_t seed = 0) noexcept;
std::uint64_t murmur64a(const void* data, std::size_t size, std::uint64_t seed = 0) noexcept;
std::uint32_t cityHash32(const void* data, std::size_t size) noexcept;
std::uint64_t cityHash64(const void* data, std::size_t size) noexcept;
/// CityHash64WithSeed: HashLen16(cityHash64(data) - k2, seed).
std::uint64_t cityHash64WithSeed(const void* data, std::size_t size, std::uint64_t seed) noexcept;
std::uint64_t rapidhash(const void* data, std::size_t size, std::uint64_t seed) noexcept;

}  // namespace hash
