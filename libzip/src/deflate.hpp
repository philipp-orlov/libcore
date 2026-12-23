// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// One-shot deflate (RFC 1951) where libdeflate is slow: data with few matches (long repeats, and data that does not
// compress), and its default level.
#pragma once

#include <cstddef>
#include <cstdint>

namespace zip::detail {

/// The most bytes `deflateFewMatches` writes for `size` bytes.
std::size_t deflateBound(std::size_t size) noexcept;

struct Deflated
{
    std::size_t read, written;
};

/// Compresses `data` into `out`, which has room for `deflateBound(size)`, as long as it has few matches. When all is read,
/// the output is a raw deflate stream. When less is, the output is whole bytes with no last block: a raw deflate stream of
/// the rest continues it. 0 read (and written) when the data has many matches from the start, or there is no memory.
Deflated deflateFewMatches(const std::uint8_t* data, std::size_t size, std::uint8_t* out) noexcept;

/// The most bytes `deflateChains` takes.
constexpr std::size_t kChainsMost = 65536;

/// Compresses as libdeflate does at its level 6, in less time: into `out`, which has room for `deflateBound(size)`. Gives
/// the size of the whole raw deflate stream, 0 for want of memory.
std::size_t deflateChains(const std::uint8_t* data, std::size_t size, std::uint8_t* out) noexcept;

/// The most bytes that `deflateToJoin` adds, and that it may read after the stream's end.
constexpr std::size_t kJoinRoom = 16;

/// Makes a whole raw deflate stream one that another can follow: clears the mark of its last block, and ends it on a
/// whole byte with an empty stored block. Gives the new size, 0 for data that is no such stream.
std::size_t deflateToJoin(std::uint8_t* data, std::size_t size) noexcept;

}  // namespace zip::detail
