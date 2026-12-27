// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// ChaCha20 and Poly1305 (RFC 8439), their AEAD, and chacha20-poly1305@openssh.com (OpenSSH
// PROTOCOL.chacha20poly1305). Constant time. Each object clears its key at its end.
#pragma once

#include <cstddef>
#include <cstdint>

namespace crypto {

/// The ChaCha20 stream. `crypt` continues the stream from call to call; a copy continues from the same place.
class ChaCha20
{
public:
    static constexpr std::size_t kKeyBytes = 32;

    /// RFC 8439: a 12-byte nonce and a 32-bit block counter. Use at most 2^32 blocks (256 GiB) with one nonce.
    ChaCha20(const std::uint8_t* key, const std::uint8_t* nonce12, std::uint32_t counter = 0) noexcept;
    /// The original form, which OpenSSH uses: an 8-byte nonce and a 64-bit block counter.
    static ChaCha20 withNonce8(const std::uint8_t* key, const std::uint8_t* nonce8, std::uint64_t counter = 0) noexcept;
    ~ChaCha20();

    /// `out` = `in` XOR the next `size` bytes of the stream. `out` can be `in`.
    void crypt(std::uint8_t* out, const std::uint8_t* in, std::size_t size) noexcept;

private:
    ChaCha20() = default;
    std::uint32_t state_[16];
    std::uint8_t block_[64];
    std::size_t left_ = 0;  ///< bytes of block_ not used yet, at its end
};

/// The Poly1305 authenticator of one message. Use a key for one message only.
class Poly1305
{
public:
    static constexpr std::size_t kKeyBytes = 32;
    static constexpr std::size_t kTagBytes = 16;

    explicit Poly1305(const std::uint8_t* key) noexcept;
    ~Poly1305();
    void update(const void* data, std::size_t size) noexcept;
    void finish(std::uint8_t* tag) noexcept;

private:
    void blocks(const std::uint8_t* data, std::size_t count, std::uint32_t highBit) noexcept;
    std::uint32_t r_[5], h_[5] = {0, 0, 0, 0, 0}, pad_[4];
    std::uint8_t pending_[16];
    std::size_t filled_ = 0;
};

/// AEAD_CHACHA20_POLY1305 of RFC 8439: `out` gets `size` bytes of ciphertext, `tag` gets 16 bytes. Key 32 bytes, nonce
/// 12 bytes. `out` can be `in`.
void chachaPolySeal(std::uint8_t* out, std::uint8_t* tag, const std::uint8_t* key, const std::uint8_t* nonce,
                    const void* associated, std::size_t associatedSize, const std::uint8_t* in,
                    std::size_t size) noexcept;
/// The reverse. False, with `out` not written, when the tag is wrong.
bool chachaPolyOpen(std::uint8_t* out, const std::uint8_t* key, const std::uint8_t* nonce, const void* associated,
                    std::size_t associatedSize, const std::uint8_t* in, std::size_t size,
                    const std::uint8_t* tag) noexcept;

/// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha): the same with a 24-byte nonce, long enough to be random.
void xchachaPolySeal(std::uint8_t* out, std::uint8_t* tag, const std::uint8_t* key, const std::uint8_t* nonce24,
                     const void* associated, std::size_t associatedSize, const std::uint8_t* in,
                     std::size_t size) noexcept;
bool xchachaPolyOpen(std::uint8_t* out, const std::uint8_t* key, const std::uint8_t* nonce24, const void* associated,
                     std::size_t associatedSize, const std::uint8_t* in, std::size_t size,
                     const std::uint8_t* tag) noexcept;

/// chacha20-poly1305@openssh.com for one direction of a connection. A packet is its 4 length bytes and its body
/// (padding length, payload, padding); `size` counts both, and not the 16 tag bytes after them. `sequence` is the
/// packet sequence number of SSH.
class SshChaChaPoly
{
public:
    static constexpr std::size_t kKeyBytes = 64;
    static constexpr std::size_t kTagBytes = 16;

    /// `key`: the 64 key bytes of the key exchange. The first 32 encrypt the body, the last 32 the length.
    explicit SshChaChaPoly(const std::uint8_t* key) noexcept;
    ~SshChaChaPoly();

    /// Encrypts or decrypts the 4 length bytes alone. The receiver reads the length with it before the packet is
    /// complete. WARNING: the length is not authenticated before `open` passes; check it against the packet limit.
    void cryptLength(std::uint8_t* out, const std::uint8_t* in, std::uint32_t sequence) const noexcept;
    /// `out` gets `size` encrypted bytes and the 16 tag bytes. `out` can be `packet`.
    void seal(std::uint8_t* out, const std::uint8_t* packet, std::size_t size, std::uint32_t sequence) const noexcept;
    /// `packet`: `size` encrypted bytes and the 16 tag bytes. `out` gets the `size` plain bytes. False, with `out` not
    /// written, when the tag is wrong. `out` can be `packet`.
    bool open(std::uint8_t* out, const std::uint8_t* packet, std::size_t size, std::uint32_t sequence) const noexcept;

private:
    std::uint8_t key_[64];
};

}  // namespace crypto
