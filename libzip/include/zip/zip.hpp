// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// libzip: deflate and inflate (zlib, gzip and raw streams) on zlib, Zstandard on libzstd and Brotli on libbrotli when
// they are found, streaming and one-shot, with a cap on what inflating may produce (a decompression bomb stops at the
// cap), and CRC-32. With libdeflate, the one-shot forms of deflate and inflate and CRC-32 use it: two to three times
// faster than zlib. No allocation of its own per call beyond the library's state and the output the caller asks for, and
// no thread unless `Options::threads` asks for them.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace zip {

enum class Format : std::uint8_t
{
    Zlib,  ///< RFC 1950
    Gzip,  ///< RFC 1952
    Raw,   ///< RFC 1951, no header
    Auto,  ///< inflate only: gzip or zlib, by the header
    Zstd,  ///< Zstandard (RFC 8878); only when built with libzstd (`zstdAvailable`)
    Brotli,  ///< Brotli (RFC 7932); only when built with libbrotli (`brotliAvailable`)
};

/// Whether this build has Zstandard.
bool zstdAvailable() noexcept;
/// Whether this build has Brotli.
bool brotliAvailable() noexcept;

enum class Status : std::uint8_t
{
    Ok,       ///< more input may come
    End,      ///< the stream ended (inflate: its trailer was read)
    Error,    ///< bad data; `message()` says what
    TooLarge, ///< inflating would pass the output cap
};

enum class Flush : std::uint8_t
{
    None,
    Sync,     ///< everything so far is output, on a byte boundary
    Full,     ///< as Sync, and the dictionary is reset
    Finish,   ///< the end of the input
};

struct Options
{
    int level = 6;        ///< deflate: 0 (none) to 9 (best); -1 the default. Zstd: 1 to 22; -1 or 0 its default (3).
                          ///< Brotli: the quality, 0 to 11; -1 its default (11)
    int windowBits = 15;  ///< 8 to 15
    int memLevel = 8;     ///< deflate: 1 to 9
    int strategy = 0;     ///< deflate: Z_DEFAULT_STRATEGY and the others, by number
    /// One-shot deflate with libdeflate, from 128 KB on: in parts, on up to so many threads, the caller's included. Each part
    /// starts with no window, so the output is some percent larger; it does not depend on the number. 0: as a whole.
    unsigned threads = 0;
    std::size_t maxOutput = 0;  ///< inflate: the most bytes it may produce over the stream's life; 0: no cap
    std::string_view dictionary;  ///< copied by the stream
    /// Brotli: encoder (or decoder) parameters as BrotliEncoderSetParameter takes them, by number; set after `level`.
    std::vector<std::pair<int, std::uint32_t>> params;
};

/// A deflate or inflate stream. `write` appends what it produces to `out`.
class Stream
{
public:
    static std::unique_ptr<Stream> deflater(Format format, const Options& options = {});
    static std::unique_ptr<Stream> inflater(Format format, const Options& options = {});
    ~Stream();
    Stream(const Stream&) = delete;
    Stream& operator=(const Stream&) = delete;

    Status write(const void* data, std::size_t size, Flush flush, std::string& out);
    /// For another stream: what was produced so far is kept, the state starts again.
    void reset();
    const char* message() const noexcept { return message_; }
    std::uint64_t totalIn() const noexcept;
    std::uint64_t totalOut() const noexcept;
    /// Bytes of input after the end of an inflated stream (a gzip member followed by another, say).
    std::size_t trailing() const noexcept { return trailing_; }

    struct Impl;

private:
    Stream() = default;
    std::unique_ptr<Impl> impl_;
    const char* message_ = "";
    std::size_t trailing_ = 0;
};

/// One-shot forms. `inflate` of gzip takes every member, as `gunzip` does.
Status deflate(Format format, std::string_view data, std::string& out, const Options& options = {});
Status inflate(Format format, std::string_view data, std::string& out, const Options& options = {}, const char** message = nullptr);

std::uint32_t crc32(std::string_view data, std::uint32_t initial = 0) noexcept;

}  // namespace zip
