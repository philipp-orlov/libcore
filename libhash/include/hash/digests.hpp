// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Message digests in portable C++, for a system whose own library does not have them (Windows CNG has no SHA-224,
// SHA-512/t, SHA3-224, BLAKE2 or RIPEMD-160, and its SHA-1 does not use the SHA instructions): SHA-1 and SHA-2
// (FIPS 180-4), SHA-3 and SHAKE (FIPS 202), BLAKE2b and BLAKE2s (RFC 7693), RIPEMD-160. No allocation. Each has update and finish; a copy continues from the same state; the object
// is not usable after finish, except to copy over.
#pragma once

#include <cstddef>
#include <cstdint>

namespace hash {

/// SHA-1, with the x86 SHA instructions when the processor has them. Not collision resistant: for old protocols only.
class Sha1
{
public:
    static constexpr std::size_t kBlockBytes = 64;
    static constexpr std::size_t kDigestBytes = 20;
    std::size_t digestBytes() const noexcept { return kDigestBytes; }
    void update(const void* data, std::size_t size) noexcept;
    void finish(std::uint8_t* out) noexcept;

private:
    std::uint32_t state_[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u};
    std::uint64_t bytes_ = 0;
    std::uint8_t pending_[64];
};

/// SHA-256, or SHA-224 with `digestBytes` 28.
class Sha256
{
public:
    static constexpr std::size_t kBlockBytes = 64;
    explicit Sha256(std::size_t digestBytes = 32) noexcept;
    std::size_t digestBytes() const noexcept { return digest_; }
    void update(const void* data, std::size_t size) noexcept;
    void finish(std::uint8_t* out) noexcept;

private:
    std::uint32_t state_[8];
    std::uint64_t bytes_ = 0;
    std::size_t digest_;
    std::uint8_t pending_[64];
};

/// SHA-512, SHA-384 (`digestBytes` 48), SHA-512/256 (32) or SHA-512/224 (28).
class Sha512
{
public:
    static constexpr std::size_t kBlockBytes = 128;
    explicit Sha512(std::size_t digestBytes = 64) noexcept;
    std::size_t digestBytes() const noexcept { return digest_; }
    void update(const void* data, std::size_t size) noexcept;
    void finish(std::uint8_t* out) noexcept;

private:
    std::uint64_t state_[8];
    std::uint64_t bytes_ = 0;
    std::size_t digest_;
    std::uint8_t pending_[128];
};

/// Keccak-f[1600] as SHA3-224/256/384/512 or as SHAKE128/256. finish squeezes any number of bytes for SHAKE.
class Keccak
{
public:
    /// SHA3 with a digest of 28, 32, 48 or 64 bytes.
    static Keccak sha3(std::size_t digestBytes) noexcept { return Keccak(200 - 2 * digestBytes, 0x06, digestBytes); }
    /// SHAKE128 (`bits` 128, 16 bytes by default) or SHAKE256 (`bits` 256, 32 bytes by default).
    static Keccak shake(unsigned bits) noexcept { return Keccak(200 - bits / 4, 0x1f, bits / 8); }

    std::size_t blockBytes() const noexcept { return rate_; }
    std::size_t digestBytes() const noexcept { return digest_; }
    void update(const void* data, std::size_t size) noexcept;
    void finish(std::uint8_t* out) noexcept { finish(out, digest_); }
    void finish(std::uint8_t* out, std::size_t size) noexcept;

private:
    Keccak(std::size_t rate, std::uint8_t pad, std::size_t digest) noexcept : rate_(rate), digest_(digest), pad_(pad) {}
    std::uint64_t state_[25] = {};
    std::size_t rate_, digest_, at_ = 0;
    std::uint8_t pad_;
};

/// BLAKE2b with a digest of 1 to 64 bytes, no key.
class Blake2b
{
public:
    static constexpr std::size_t kBlockBytes = 128;
    explicit Blake2b(std::size_t digestBytes = 64) noexcept;
    std::size_t digestBytes() const noexcept { return digest_; }
    void update(const void* data, std::size_t size) noexcept;
    void finish(std::uint8_t* out) noexcept;

private:
    void compress(const std::uint8_t* block, bool last) noexcept;
    std::uint64_t h_[8];
    std::uint64_t count_[2] = {0, 0};
    std::size_t digest_, filled_ = 0;
    std::uint8_t buffer_[128];
};

/// BLAKE2s with a digest of 1 to 32 bytes, with no key or with a key of 1 to 32 bytes (the MAC of RFC 7693 §2.9). An
/// object made with a key holds it until finish(): the owner clears the object when the key is a secret.
class Blake2s
{
public:
    static constexpr std::size_t kBlockBytes = 64;
    explicit Blake2s(std::size_t digestBytes = 32) noexcept;
    Blake2s(const void* key, std::size_t keyBytes, std::size_t digestBytes) noexcept;
    std::size_t digestBytes() const noexcept { return digest_; }
    void update(const void* data, std::size_t size) noexcept;
    void finish(std::uint8_t* out) noexcept;

private:
    void compress(const std::uint8_t* block, bool last) noexcept;
    std::uint32_t h_[8];
    std::uint32_t count_[2] = {0, 0};
    std::size_t digest_, filled_ = 0;
    std::uint8_t buffer_[64];
};

/// RIPEMD-160.
class Ripemd160
{
public:
    static constexpr std::size_t kBlockBytes = 64;
    static constexpr std::size_t kDigestBytes = 20;
    std::size_t digestBytes() const noexcept { return kDigestBytes; }
    void update(const void* data, std::size_t size) noexcept;
    void finish(std::uint8_t* out) noexcept;

private:
    std::uint32_t state_[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u};
    std::uint64_t bytes_ = 0;
    std::uint8_t pending_[64];
};

}  // namespace hash
