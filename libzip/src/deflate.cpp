// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "deflate.hpp"
#include "base/platform.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <memory>
#include <new>
#include <utility>

#if defined(__ARM_NEON) && defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace zip::detail {

namespace {

constexpr unsigned kWindow = 32768, kMinMatch = 3, kMaxMatch = 258;
constexpr unsigned kSetBits = 13;               // the sets of the matcher's table
constexpr unsigned kLitLenSymbols = 286, kDistSymbols = 30, kEnd = 256;
constexpr std::size_t kBlockSequences = 16384;  // the most matches in a block
constexpr std::size_t kLeastBlock = 5000;       // the fewest bytes in a block that another one follows
constexpr std::size_t kFirstPart = 8192, kPart = 65536;  // the input looked at, at first and then, for its kind
constexpr std::size_t kFewMatches = 64;         // at most one for so many bytes

inline std::uint64_t load64(const std::uint8_t* p) noexcept
{
    std::uint64_t v;
    std::memcpy(&v, p, 8);
    return v;
}
inline unsigned sameBytes(std::uint64_t difference) noexcept
{
    return unsigned(std::endian::native == std::endian::little ? std::countr_zero(difference) : std::countl_zero(difference)) / 8;
}

/// How many bytes at `a` and `b` are the same, up to `most`.
inline std::size_t matchLength(const std::uint8_t* a, const std::uint8_t* b, std::size_t most) noexcept
{
    std::size_t n = 0;
    for (; n + 8 <= most; n += 8)
        if (const std::uint64_t d = load64(a + n) ^ load64(b + n); BASE_LIKELY(d))
            return n + sameBytes(d);
    while (n < most && a[n] == b[n])
        ++n;
    return n;
}

// ------------------------------------------------------------------ codes ---

constexpr std::array<std::uint16_t, 29> kLengthBase = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                                       31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
constexpr std::array<std::uint8_t, 29> kLengthExtra = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
constexpr auto kLengthSlot = [] {
    std::array<std::uint8_t, kMaxMatch + 1> t{};
    for (unsigned s = 0; s < 29; ++s)
        for (unsigned l = kLengthBase[s]; l <= kMaxMatch && (s == 28 || l < kLengthBase[s + 1]); ++l)
            t[l] = std::uint8_t(s);
    return t;
}();

/// The distance's slot: two for each power of two.
inline unsigned distSlot(unsigned distance) noexcept
{
    const unsigned d = distance - 1;
    if (d < 4)
        return d;
    const unsigned top = 31 - unsigned(std::countl_zero(d));
    return 2 * top + ((d >> (top - 1)) & 1);
}
inline unsigned distExtra(unsigned slot) noexcept { return slot < 4 ? 0 : slot / 2 - 1; }
inline unsigned distBase(unsigned slot) noexcept { return slot < 4 ? slot + 1 : ((2 + (slot & 1)) << (slot / 2 - 1)) + 1; }

/// The symbols that `freq` counts at all, in order: gives how many. `names` has room for `n`.
unsigned symbolsUsed(const std::uint32_t* freq, unsigned n, std::uint16_t* names) noexcept
{
    unsigned used = 0, i = 0;
#if defined(__ARM_NEON) && defined(__aarch64__)
    for (; i + 16 <= n; i += 16) {
        // Four bits of a mask for each of sixteen.
        const auto some = [&](unsigned k) { return vmovn_u32(vtstq_u32(vld1q_u32(freq + i + k), vld1q_u32(freq + i + k))); };
        const uint8x16_t m = vcombine_u8(vmovn_u16(vcombine_u16(some(0), some(4))), vmovn_u16(vcombine_u16(some(8), some(12))));
        std::uint64_t bits = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(m), 4)), 0) & 0x1111111111111111ull;
        for (; bits; bits &= bits - 1)
            names[used++] = std::uint16_t(i + (unsigned(std::countr_zero(bits)) >> 2));
    }
#endif
    for (; i < n; ++i)
        if (freq[i])
            names[used++] = std::uint16_t(i);
    return used;
}

/// The lengths of a Huffman code for `freq`, none above `limit`: as Moffat and Katajainen make them in place, then the
/// ones too long shortened and others lengthened until the code is complete.
void codeLengths(const std::uint32_t* freq, unsigned n, unsigned limit, std::uint8_t* length) noexcept
{
    std::uint16_t names[kLitLenSymbols];
    const unsigned used = symbolsUsed(freq, n, names);
    std::memset(length, 0, n);
    // By how often they come: counted up to 63, the few that come more often sorted.
    constexpr unsigned kOften = 64;
    std::uint64_t sorted[kLitLenSymbols];
    std::uint16_t place[kOften + 1] = {};
    for (unsigned i = 0; i < used; ++i)
        ++place[std::min(freq[names[i]], kOften)];
    const unsigned often = place[kOften];
    for (unsigned k = 0, from = 0; k <= kOften; ++k)
        from += std::exchange(place[k], std::uint16_t(from));
    for (unsigned i = 0; i < used; ++i)
        sorted[place[std::min(freq[names[i]], kOften)]++] = std::uint64_t(freq[names[i]]) << 16 | names[i];
    if (used <= 2) {
        // (One symbol takes a code of one bit, as zlib writes it, and a second one makes the code complete.)
        for (unsigned i = 0; i < used; ++i)
            length[sorted[i] & 0xFFFF] = 1;
        if (used == 1)
            length[(sorted[0] & 0xFFFF) == 0 ? 1 : 0] = 1;
        return;
    }
    std::sort(sorted + (used - often), sorted + used);
    std::uint32_t a[kLitLenSymbols];
    for (unsigned i = 0; i < used; ++i)
        a[i] = std::uint32_t(sorted[i] >> 16);
    // The parents, then the depths of the inner nodes, then the depths of the leaves, all in `a`.
    a[0] += a[1];
    unsigned root = 0, leaf = 2;
    for (unsigned next = 1; next + 1 < used; ++next) {
        if (leaf >= used || a[root] < a[leaf]) {
            a[next] = a[root];
            a[root++] = next;
        } else {
            a[next] = a[leaf++];
        }
        if (leaf >= used || (root < next && a[root] < a[leaf])) {
            a[next] += a[root];
            a[root++] = next;
        } else {
            a[next] += a[leaf++];
        }
    }
    a[used - 2] = 0;
    for (unsigned next = used - 2; next-- > 0;)
        a[next] = a[a[next]] + 1;
    unsigned count[33] = {};
    {
        unsigned available = 1, inner = 0, depth = 0;
        int at = int(used) - 2;
        while (available > 0) {
            while (at >= 0 && a[at] == depth) {
                ++inner;
                --at;
            }
            const unsigned leaves = available - inner;
            count[std::min(depth, 32u)] += leaves;
            available = 2 * inner;
            ++depth;
            inner = 0;
        }
    }
    // Kraft's sum in units of 2^-limit.
    for (unsigned l = limit + 1; l <= 32; ++l) {
        count[limit] += count[l];
        count[l] = 0;
    }
    std::uint32_t sum = 0;
    for (unsigned l = 1; l <= limit; ++l)
        sum += count[l] << (limit - l);
    while (sum > 1u << limit) {
        // A leaf of the longest length goes beside one that is lengthened by a bit.
        unsigned l = limit - 1;
        while (!count[l])
            --l;
        --count[l];
        count[l + 1] += 2;
        --count[limit];
        --sum;
    }
    // The rarest symbols take the longest codes.
    unsigned at = 0;
    for (unsigned l = limit; l > 0; --l)
        for (unsigned k = count[l]; k > 0; --k)
            length[sorted[at++] & 0xFFFF] = std::uint8_t(l);
}

constexpr auto kReversed = [] {
    std::array<std::uint8_t, 256> t{};
    for (unsigned i = 0; i < 256; ++i)
        for (unsigned b = 0; b < 8; ++b)
            t[i] = std::uint8_t(t[i] | (i >> b & 1) << (7 - b));
    return t;
}();

/// The codes of the lengths, their bits in the order they are written.
void codesOf(const std::uint8_t* length, unsigned n, std::uint16_t* code) noexcept
{
    unsigned count[16] = {}, next[16] = {};
    std::uint16_t names[288];
    unsigned used = 0;
    for (unsigned i = 0; i < n; ++i) {
        names[used] = std::uint16_t(i);
        used += length[i] != 0;
    }
    for (unsigned k = 0; k < used; ++k)
        ++count[length[names[k]]];
    for (unsigned l = 1; l < 16; ++l)
        next[l] = (next[l - 1] + count[l - 1]) << 1;
    for (unsigned k = 0; k < used; ++k) {
        const unsigned l = length[names[k]], c = next[l]++;
        code[names[k]] = std::uint16_t((unsigned(kReversed[c & 0xFF]) << 8 | kReversed[c >> 8]) >> (16 - l));
    }
}

struct Bits
{
    std::uint8_t* out;
    std::uint64_t held = 0;
    unsigned count = 0;

    void add(std::uint64_t bits, unsigned n) noexcept
    {
        held |= bits << count;
        count += n;
    }
    /// The whole bytes held go out (eight bytes are written whatever they are): below eight bits are held after.
    void flush() noexcept
    {
        if constexpr (std::endian::native == std::endian::little) {
            std::memcpy(out, &held, 8);
        } else {
            for (unsigned i = 0; i < 8; ++i)
                out[i] = std::uint8_t(held >> (8 * i));
        }
        out += count >> 3;
        held = (count >> 3) == 8 ? 0 : held >> (count & ~7u);
        count &= 7;
    }
    void align() noexcept
    {
        flush();
        if (count) {
            *out++ = std::uint8_t(held);
            held = 0;
            count = 0;
        }
    }
};

// ----------------------------------------------------------------- blocks ---

/// Literals, then a match.
struct Sequence
{
    std::uint32_t run;           ///< the literals before the match
    std::uint16_t length, away;  ///< the match, `away` its distance less one; length 0: only literals (the end of a block)
};

/// What a matcher found, and how a block of it is written.
struct Writer
{
    Sequence sequences[kBlockSequences + 1];
    std::uint32_t litFreq[kLitLenSymbols], distFreq[kDistSymbols];  ///< of the block so far

    Bits bits{nullptr};
    const std::uint8_t* data = nullptr;
    std::size_t size = 0;

    void writeBlock(std::size_t from, std::size_t to, std::size_t n, bool last) noexcept;
    void stored(std::size_t from, std::size_t to, bool last) noexcept;
};

struct Deflater : Writer
{
    std::uint64_t sets[1u << kSetBits];

    std::size_t run() noexcept;
};

void Writer::stored(std::size_t from, std::size_t to, bool last) noexcept
{
    do {
        const std::size_t n = std::min<std::size_t>(to - from, 65535);
        bits.add(last && from + n == to, 3);
        bits.align();
        const std::uint8_t head[4] = {std::uint8_t(n), std::uint8_t(n >> 8), std::uint8_t(~n), std::uint8_t(~n >> 8)};
        std::memcpy(bits.out, head, 4);
        if (n)
            std::memcpy(bits.out + 4, data + from, n);
        bits.out += 4 + n;
        from += n;
    } while (from < to);
}

void Writer::writeBlock(std::size_t from, std::size_t to, std::size_t n, bool last) noexcept
{
    static constexpr std::uint8_t kOrder[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    std::uint8_t length[kLitLenSymbols + kDistSymbols];
    std::uint8_t *lit = length, distLength[kDistSymbols];
    litFreq[kEnd] = 1;
    codeLengths(litFreq, kLitLenSymbols, 15, lit);
    codeLengths(distFreq, kDistSymbols, 15, distLength);
    unsigned lits = kLitLenSymbols, dists = kDistSymbols;
    while (lits > 257 && !lit[lits - 1])
        --lits;
    while (dists > 1 && !distLength[dists - 1])
        --dists;
    // The lengths of both codes as runs: symbol, and its extra bits.
    std::memcpy(length + lits, distLength, dists);
    std::uint16_t runs[kLitLenSymbols + kDistSymbols];
    std::uint32_t runFreq[19] = {};
    unsigned runCount = 0;
    for (unsigned i = 0; i < lits + dists;) {
        const unsigned v = length[i];
        unsigned r = 1;
        while (i + r < lits + dists && length[i + r] == v)
            ++r;
        i += r;
        const auto put = [&](unsigned symbol, unsigned extra) {
            runs[runCount++] = std::uint16_t(symbol | extra << 8);
            ++runFreq[symbol];
        };
        if (v == 0) {
            while (r >= 11) {
                const unsigned k = std::min(r, 138u);
                put(18, k - 11);
                r -= k;
            }
            if (r >= 3) {
                put(17, r - 3);
                r = 0;
            }
        } else if (r >= 4) {
            put(v, 0);
            --r;
            while (r >= 3) {
                const unsigned k = std::min(r, 6u);
                put(16, k - 3);
                r -= k;
            }
        }
        for (; r; --r)
            put(v, 0);
    }
    std::uint8_t runLength[19];
    codeLengths(runFreq, 19, 7, runLength);
    unsigned orders = 19;
    while (orders > 4 && !runLength[kOrder[orders - 1]])
        --orders;

    std::uint64_t extra = 0, dynamic = 3 + 14 + 3 * orders, fixed = 3;
    for (unsigned s = 0; s < 19; ++s)
        dynamic += std::uint64_t(runFreq[s]) * (runLength[s] + (s == 16 ? 2 : s == 17 ? 3 : s == 18 ? 7 : 0));
    for (unsigned s = 0; s < kLitLenSymbols; ++s) {
        dynamic += std::uint64_t(litFreq[s]) * lit[s];
        fixed += std::uint64_t(litFreq[s]) * (s < 144 ? 8 : s < 256 ? 9 : s < 280 ? 7 : 8);
        if (s > 256)
            extra += std::uint64_t(litFreq[s]) * kLengthExtra[s - 257];
    }
    for (unsigned s = 0; s < kDistSymbols; ++s) {
        dynamic += std::uint64_t(distFreq[s]) * distLength[s];
        fixed += std::uint64_t(distFreq[s]) * 5;
        extra += std::uint64_t(distFreq[s]) * distExtra(s);
    }
    const std::uint64_t plain = std::uint64_t(to - from) * 8 + 40 * ((to - from) / 65535 + 1);
    if (plain <= std::min(dynamic, fixed) + extra) {
        stored(from, to, last);
        return;
    }
    std::uint8_t fixedLit[288];
    std::uint16_t litCode[288], distCode[kDistSymbols];
    if (fixed <= dynamic) {
        bits.add(unsigned(last) | 1 << 1, 3);
        for (unsigned s = 0; s < 288; ++s)
            fixedLit[s] = s < 144 ? 8 : s < 256 ? 9 : s < 280 ? 7 : 8;
        std::memset(distLength, 5, sizeof distLength);
        codesOf(fixedLit, 288, litCode);
        lit = fixedLit;
    } else {
        bits.add(unsigned(last) | 2 << 1, 3);
        bits.add(lits - 257, 5);
        bits.add(dists - 1, 5);
        bits.add(orders - 4, 4);
        bits.flush();
        for (unsigned i = 0; i < orders; ++i) {
            bits.add(runLength[kOrder[i]], 3);
            if (i % 16 == 15)
                bits.flush();
        }
        bits.flush();
        std::uint16_t runCode[19] = {};
        codesOf(runLength, 19, runCode);
        for (unsigned i = 0; i < runCount; ++i) {
            const unsigned s = runs[i] & 0xFF;
            bits.add(runCode[s], runLength[s]);
            bits.add(runs[i] >> 8, s == 16 ? 2 : s == 17 ? 3 : s == 18 ? 7 : 0);
            bits.flush();
        }
        codesOf(lit, lits, litCode);
    }
    codesOf(distLength, kDistSymbols, distCode);

    // What a token writes, ready: the code below its length in bits. 
    std::uint32_t litOut[256], lengthOut[29];
    for (unsigned s = 0; s < 256; ++s)
        litOut[s] = lit[s] ? std::uint32_t(litCode[s]) << 8 | lit[s] : 0;
    for (unsigned slot = 0; slot < 29; ++slot)
        lengthOut[slot] = lit[257 + slot] ? std::uint32_t(litCode[257 + slot]) << 8 | lit[257 + slot] : 0;
    Bits b = bits;
    const std::uint8_t* p = data + from;
    for (std::size_t i = 0; i < n; ++i) {
        const Sequence q = sequences[i];
        const std::uint8_t* const stop = p + q.run;
        b.flush();
        // (Below eight bits are held after a flush: three codes of 15 bits, or a length and a distance, fit always.)
        while (stop - p > 3) {
            const std::uint32_t x = litOut[p[0]], y = litOut[p[1]], z = litOut[p[2]];
            b.add(x >> 8, x & 0xFF);
            b.add(y >> 8, y & 0xFF);
            b.add(z >> 8, z & 0xFF);
            b.flush();
            p += 3;
        }
        // (The last ones, up to three, with no branch on how many: one that is not there has no bits.)
        const auto left = unsigned(stop - p);
        const std::uint32_t x = left > 0 ? litOut[p[0]] : 0, y = left > 1 ? litOut[p[1]] : 0, z = left > 2 ? litOut[p[2]] : 0;
        b.add(x >> 8, x & 0xFF);
        b.add(y >> 8, y & 0xFF);
        b.add(z >> 8, z & 0xFF);
        b.flush();
        p = stop;
        if (!q.length)
            break;
        p += q.length;
        const unsigned lengthSlot = kLengthSlot[q.length];
        const std::uint32_t l = lengthOut[lengthSlot];
        const unsigned distance = q.away + 1u, slot = distSlot(distance);
        b.add(l >> 8, l & 0xFF);
        b.add(q.length - kLengthBase[lengthSlot], kLengthExtra[lengthSlot]);
        b.add(std::uint64_t(distance - distBase(slot)) << distLength[slot] | distCode[slot], distLength[slot] + distExtra(slot));
    }
    b.flush();
    b.add(litCode[kEnd], lit[kEnd]);
    b.flush();
    bits = b;
}

/// Gives how much of the data it took. The four latest positions of a hash of four bytes are together in a word, 16 bits
/// each, the latest lowest: all are loaded and compared at the same time, and hardly a branch depends on the data. What
/// is there is a match when its bytes are the same, however old the entry is.
std::size_t Deflater::run() noexcept
{
    std::memset(sets, 0, sizeof sets);
    const std::uint8_t* const base = data;
    const std::size_t end = size, hashEnd = size >= 16 ? size - 16 : 0;

    const auto setOf = [&](std::uint64_t v) -> std::uint64_t& { return sets[std::uint32_t(std::uint32_t(v) * 0x9E3779B1u) >> (32 - kSetBits)]; };
    const auto insert = [&](std::size_t at) {
        std::uint64_t& w = setOf(load64(base + at));
        w = w << 16 | (at & 0xFFFF);
    };
    struct Found
    {
        std::uint32_t length, distance;
    };
    // The best match for `at`, which goes into the table.
    const auto search = [&](std::size_t at) -> Found {
        const std::uint8_t* const p = base + at;
        const std::uint64_t v = load64(p);
        const std::uint32_t limit = std::uint32_t(std::min<std::size_t>(at, kWindow));
        std::uint64_t& set = setOf(v);
        const std::uint64_t w = set;
        set = w << 16 | (at & 0xFFFF);
        // The length (up to eight) above the nearness: the greatest is the longest match, and the nearest of these.
        std::uint32_t best = 0, whole = 0;
        for (unsigned k = 0; k < 4; ++k) {
            const std::uint32_t d = std::uint16_t(at - (w >> (16 * k)));
            const bool valid = d - 1 < limit;
            const std::uint64_t x = load64(p - (valid ? d : 0)) ^ v;
            const std::uint32_t n = !valid ? 0 : x ? sameBytes(x) : 8;
            whole |= std::uint32_t(n == 8) << k;
            best = std::max(best, n << 16 | (0xFFFF - d));
        }
        if (!whole)
            return {best >> 16, 0xFFFF - (best & 0xFFFF)};
        const std::size_t most = std::min<std::size_t>(kMaxMatch, end - at);
        const auto distanceOf = [&](unsigned k) { return unsigned(std::uint16_t(at - (w >> (16 * k)))); };
        const unsigned d = distanceOf(unsigned(std::countr_zero(whole)));
        Found f{std::uint32_t(8 + matchLength(p + 8, p + 8 - d, most - 8)), d};
        while ((whole &= whole - 1) && f.length < most) {
            const unsigned e = distanceOf(unsigned(std::countr_zero(whole)));
            if (load64(p + f.length - 7) == load64(p + f.length - 7 - e))
                f = {std::uint32_t(8 + matchLength(p + 8, p + 8 - e, most - 8)), e};
        }
        return f;
    };

    std::size_t n = 0, blockFrom = 0, at = 0, written = 0;  // (`written`: what the sequences cover)
    std::size_t matches = 0, partFrom = 0, partEnd = kFirstPart;
    const auto endBlock = [&](std::size_t upTo, bool last) {
        sequences[n++] = {std::uint32_t(upTo - written), 0, 0};
        writeBlock(blockFrom, upTo, n, last);
        blockFrom = written = upTo;
        n = 0;
        std::memset(litFreq, 0, sizeof litFreq);
        std::memset(distFreq, 0, sizeof distFreq);
    };
    std::memset(litFreq, 0, sizeof litFreq);
    std::memset(distFreq, 0, sizeof distFreq);
    const auto literals = [&](std::size_t count) {
        for (; count; --count)
            ++litFreq[base[at++]];
    };
    const auto put = [&](std::size_t length, unsigned distance) {
        sequences[n++] = {std::uint32_t(at - written), std::uint16_t(length), std::uint16_t(distance - 1)};
        ++litFreq[257 + kLengthSlot[length]];
        ++distFreq[distSlot(distance)];
        at += length;
        written = at;
    };
    // (What a match saves, about, in quarters of a literal: its length less the bits of its distance.)
    const auto worth = [](const Found& f) { return 4 * int(f.length) + std::countl_zero(f.distance | 1); };
    while (at < hashEnd) {
        if (n >= kBlockSequences - 1 || at - blockFrom >= (1u << 20))
            endBlock(at, false);
        if (at >= partEnd) {
            if (matches > (at - partFrom) / kFewMatches) {
                if (!partFrom)
                    return 0;
                endBlock(at, false);
                stored(at, at, false);  // (an empty one: the output ends with a whole byte)
                return at;
            }
            matches = 0;
            partFrom = at;
            partEnd = at + kPart;
        }
        Found m = search(at);
        if (m.length < 4) {
            // Data that has no matches (compressed already, say) is stepped over faster and faster.
            const std::size_t skip = std::min((at - written) >> 6, std::min<std::size_t>(32, hashEnd - at - 1));
            ++litFreq[base[at++]];
            if (BASE_UNLIKELY(skip))
                literals(skip);
            continue;
        }
        std::size_t done = at + 1;  // the tables have what is before it
        while (m.length < 16 && at + 1 < hashEnd) {
            const Found next = search(at + 1);
            ++done;
            if (next.length < 4 || worth(next) <= worth(m) + 2)
                break;
            ++litFreq[base[at++]];
            m = next;
        }
        ++matches;
        if (m.length < kMaxMatch) {
            put(m.length, m.distance);
            const std::size_t stop = std::min(at, hashEnd);
            for (; done < stop; ++done)
                insert(done);
            continue;
        }
        // A long repeat: all of it at once, and only its end goes into the tables.
        std::size_t left = matchLength(base + at, base + at - m.distance, end - at);
        while (left >= kMinMatch) {
            const std::size_t length = left >= kMaxMatch + kMinMatch || left <= kMaxMatch ? std::min<std::size_t>(left, kMaxMatch) : left - kMinMatch;
            if (n >= kBlockSequences - 1)
                endBlock(at, false);
            put(length, m.distance);
            left -= length;
        }
        const std::size_t stop = std::min(at, hashEnd);
        for (std::size_t i = std::max(done, stop < 64 ? 0 : stop - 64); i < stop; ++i)
            insert(i);
    }
    literals(end - at);
    endBlock(end, true);
    bits.align();
    return end;
}

// ------------------------------------------------------------------ joining ---

inline std::uint64_t littleAt(const std::uint8_t* p) noexcept
{
    std::uint64_t v = load64(p);
    if constexpr (std::endian::native == std::endian::big) {
        v = (v & 0x00FF00FF00FF00FF) << 8 | (v >> 8 & 0x00FF00FF00FF00FF);
        v = (v & 0x0000FFFF0000FFFF) << 16 | (v >> 16 & 0x0000FFFF0000FFFF);
        v = v << 32 | v >> 32;
    }
    return v;
}
/// The bits from the bit `at` on: 57 of them at least.
inline std::uint64_t bitsAt(const std::uint8_t* data, std::size_t at) noexcept { return littleAt(data + (at >> 3)) >> (at & 7); }

/// Walks over the blocks of a stream: only how long each symbol is counts, not what it stands for.
struct Walker
{
    /// An entry: the bits of the code and those after it, the marks (a match; the block's end, or no code), and from bit 16
    /// on the bits of the code alone.
    static constexpr std::uint32_t kMatch = 0x100, kStop = 0x200, kLong = 0x400;
    static constexpr unsigned kRunBits = 12;
    std::uint32_t litLen[1u << 15];
    std::uint16_t run[1u << kRunBits];  ///< the literals that these bits hold, and the match or the end after them; kLong: not one
    std::uint8_t dist[1u << 15];
    unsigned litMask = 0, distMask = 0;

    /// Fills a table for the code of these lengths; gives its mask. `entry(symbol, length)` is what the table holds.
    template <class T, class F>
    static unsigned fill(T* table, T none, const std::uint8_t* length, unsigned n, F entry) noexcept
    {
        std::uint16_t code[kLitLenSymbols + 2];
        codesOf(length, n, code);
        const unsigned size = 1u << *std::max_element(length, length + n);
        std::fill(table, table + size, none);
        for (unsigned i = 0; i < n; ++i)
            if (length[i])
                for (unsigned at = code[i]; at < size; at += 1u << length[i])
                    table[at] = entry(i, length[i]);
        return size - 1;
    }
    void tables(const std::uint8_t* length, unsigned litLens, unsigned dists) noexcept
    {
        litMask = fill(litLen, kStop, length, litLens, [](unsigned s, unsigned l) {
            const unsigned more = s > kEnd && s < kLitLenSymbols ? kLengthExtra[s - 257] : 0;
            return std::uint32_t(l << 16 | (l + more) | (s < kEnd ? 0 : s == kEnd ? kStop : kMatch));
        });
        for (unsigned i = 0; i < 1u << kRunBits; ++i) {
            unsigned bits = 0, marks = 0;
            while (!marks) {
                const std::uint32_t e = litLen[i >> bits & litMask];
                if (!(e >> 16) || bits + (e >> 16) > kRunBits)
                    break;
                bits += e & 0xFF;
                marks = e & (kMatch | kStop);
            }
            run[i] = std::uint16_t(bits ? bits | marks : kLong);
        }
        distMask = fill(dist, std::uint8_t(0), length + litLens, dists, [](unsigned s, unsigned l) { return std::uint8_t(l + distExtra(s)); });
    }
    /// The bit after the block whose header's first three bits end at `at`; 0 when there is none before `end`.
    std::size_t skip(const std::uint8_t* data, std::size_t at, std::size_t end, unsigned kind) noexcept;
};

std::size_t Walker::skip(const std::uint8_t* data, std::size_t at, std::size_t end, unsigned kind) noexcept
{
    std::uint8_t length[kLitLenSymbols + 2 + 32] = {};
    if (kind == 0) {
        at = (at + 7) & ~std::size_t(7);
        at += 32 + 8 * (bitsAt(data, at) & 0xFFFF);
        return at <= end ? at : 0;
    }
    if (kind == 1) {
        for (unsigned i = 0; i < 288; ++i)
            length[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        std::fill(length + 288, length + 320, std::uint8_t(5));
        tables(length, 288, 32);
    } else if (kind == 2) {
        std::uint64_t v = bitsAt(data, at);
        const unsigned litLens = 257 + (v & 31), dists = 1 + (v >> 5 & 31), n = 4 + (v >> 10 & 15);
        at += 14;
        std::uint8_t ofLengths[19] = {}, bits[1u << 7], symbols[1u << 7];
        v = bitsAt(data, at);
        for (unsigned i = 0; i < n; ++i)
            ofLengths[std::array<std::uint8_t, 19>{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}[i]] = (i < 18 ? v >> (3 * i) : bitsAt(data, at + 54)) & 7;
        at += 3 * n;
        const unsigned mask = fill(bits, std::uint8_t(0), ofLengths, 19, [](unsigned, unsigned l) { return std::uint8_t(l); });
        fill(symbols, std::uint8_t(0), ofLengths, 19, [](unsigned s, unsigned) { return std::uint8_t(s); });
        if (litLens > 288)
            return 0;
        for (unsigned i = 0; i < litLens + dists;) {
            v = bitsAt(data, at);
            const unsigned l = bits[v & mask], s = symbols[v & mask];
            if (!l || at >= end)
                return 0;
            v >>= l;
            at += l;
            if (s < 16) {
                length[i++] = std::uint8_t(s);
                continue;
            }
            const unsigned extra = s == 16 ? 2 : s == 17 ? 3 : 7, times = (s == 18 ? 11 : 3) + (v & ((1u << extra) - 1));
            if (i + times > litLens + dists || (s == 16 && !i))
                return 0;
            std::fill_n(length + i, times, s == 16 ? length[i - 1] : std::uint8_t(0));
            i += times;
            at += extra;
        }
        tables(length, litLens, dists);
    } else {
        return 0;
    }
    // `held` has the next bits, `count` of them, 56 or more after each fill; `next` is the first byte not in them.
    const std::uint8_t* next = data + (at >> 3);
    const std::uint8_t* const stop = data + (end >> 3) + 8;
    std::uint64_t held = littleAt(next) >> (at & 7);
    unsigned count = 56 - unsigned(at & 7);
    next += 7;
    for (;;) {
        held |= littleAt(next) << count;
        next += (63 - count) >> 3;
        count |= 56;
        std::uint32_t e = run[held & ((1u << kRunBits) - 1)];
        if (BASE_UNLIKELY(e & kLong))
            e = litLen[held & litMask];
        // (Both ways are the same instructions: whether a match comes is as good as random.)
        const unsigned l = e & 0xFF, d = dist[held >> l & distMask], all = l + (e & kMatch ? d : 0);
        held >>= all;
        count -= all;
        if (BASE_UNLIKELY(e & kStop))
            break;
        if (BASE_UNLIKELY(next > stop))
            return 0;
    }
    const std::size_t to = 8 * std::size_t(next - data) - count;
    return to > at && to <= end ? to : 0;
}

}  // namespace

std::size_t deflateToJoin(std::uint8_t* data, std::size_t size) noexcept
{
    const std::unique_ptr<Walker> w(new (std::nothrow) Walker);
    if (!w)
        return 0;
    const std::size_t end = 8 * size;
    std::size_t at = 0;
    for (;;) {
        const std::size_t from = at;
        if (at + 3 > end)
            return 0;
        const unsigned v = unsigned(bitsAt(data, at)) & 7;
        at = w->skip(data, at + 3, end, v >> 1);
        if (!at)
            return 0;
        if (v & 1) {
            data[from >> 3] = std::uint8_t(data[from >> 3] & ~(1u << (from & 7)));
            break;
        }
    }
    // Three bits and those up to the next byte are zero; then the length, 0, and its complement.
    if (at & 7)
        data[at >> 3] = std::uint8_t(data[at >> 3] & ((1u << (at & 7)) - 1));
    else
        data[at >> 3] = 0;
    const std::size_t to = (at + 3 + 7) >> 3;
    if (to > (at >> 3) + 1)
        data[to - 1] = 0;
    const std::uint8_t empty[4] = {0, 0, 0xFF, 0xFF};
    std::memcpy(data + to, empty, 4);
    return to + 4;
}

std::size_t deflateBound(std::size_t size) noexcept
{
    // Blocks that grow are stored: five bytes for each block, of `kLeastBlock` at least but for the last one. (The end has
    // room for a flush.)
    return size + 5 * (size / kLeastBlock + 2) + 16;
}

namespace {

inline std::uint32_t load32(const std::uint8_t* p) noexcept
{
    std::uint32_t v;
    std::memcpy(&v, p, 4);
    return v;
}

/// Whether the data has changed since its block began, so that another block is worth its own codes: how often eight
/// kinds of literals, and short and long matches, came lately against before. As libdeflate does it.
struct Change
{
    static constexpr std::size_t kLook = 1024;       // the bytes between two looks
    static constexpr std::uint32_t kEnough = 512;    // the literals and matches that a look needs
    std::array<std::uint32_t, 10> before;
    std::uint32_t seen;

    void clear() noexcept { *this = {}; }
    /// `freq` counts the block's literals and matches so far.
    bool changed(const std::uint32_t* freq, std::size_t blockSize) noexcept
    {
        std::array<std::uint32_t, 10> now{};
        for (unsigned c = 0; c < 256; c += 2) {
            now[c >> 5 & 6] += freq[c];
            now[(c >> 5 & 6) | 1] += freq[c + 1];
        }
        for (unsigned k = 0; k < 29; ++k)
            now[8 + (kLengthBase[k] >= 9)] += freq[257 + k];
        std::uint32_t all = 0;
        for (const std::uint32_t n : now)
            all += n;
        const std::uint32_t fresh = all - seen;
        if (fresh < kEnough)
            return false;
        if (seen) {
            std::uint64_t apart = 0;
            for (unsigned i = 0; i < 10; ++i) {
                const std::int64_t d = std::int64_t(before[i]) * fresh - std::int64_t(now[i] - before[i]) * seen;
                apart += std::uint64_t(d < 0 ? -d : d);
            }
            if (apart + std::uint64_t(blockSize / 4096) * seen >= std::uint64_t(fresh) * 200 / 512 * seen)
                return true;
        }
        before = now;
        seen = all;
        return false;
    }
};

/// The matcher of libdeflate's level 6 (a chain of the places of each hash of four bytes, the last place of each hash of
/// three, and a look at the next byte before a match is taken), with tables as large as the data asks for, and places that
/// are just that: no window slides.
struct ChainDeflater : Writer
{
    static constexpr unsigned kDepth = 35, kNice = 65;  // the most places looked at, and a match long enough to stop at
    static constexpr unsigned kFar = 8192;              // a match of three bytes from further away costs more than it saves

    // A place is kept as itself plus one: 0 is none. (The last three places are not kept.)
    std::uint16_t next[kChainsMost], last3[1u << 12], last4[1u << 15];
    Change change;

    void run() noexcept;
};
static_assert(kChainsMost <= 65536);

void ChainDeflater::run() noexcept
{
    struct Found
    {
        std::uint32_t length, distance;  ///< distance 0: none
    };
    const std::uint8_t* const base = data;
    const std::size_t end = size, stop = end >= 4 ? end - 3 : 0;  // from `stop` on there are no four bytes
    const unsigned width = 64 - unsigned(std::countl_zero(std::uint64_t(end))), bits4 = std::clamp(width, 9u, 15u), bits3 = std::min(bits4, 12u);
    std::memset(last3, 0, sizeof(std::uint16_t) << bits3);
    std::memset(last4, 0, sizeof(std::uint16_t) << bits4);
    std::memset(litFreq, 0, sizeof litFreq);
    std::memset(distFreq, 0, sizeof distFreq);
    change.clear();
    const auto three = [](std::uint32_t v) { return std::endian::native == std::endian::little ? v << 8 : v & ~0xFFu; };
    const auto hash = [](std::uint32_t v, unsigned width) { return v * 0x9E3779B1u >> (32 - width); };

    // Where few different bytes are in use, a literal is short, and so is no match worth it that is not longer than it.
    unsigned least = kMinMatch;
    if (end >= 512) {
        bool seen[256] = {};
        for (std::size_t i = 0; i < std::min<std::size_t>(end, 2048); ++i)
            seen[base[i]] = true;
        const auto kinds = std::count(std::begin(seen), std::end(seen), true);
        least = kinds < 6 ? 9 : kinds < 8 ? 8 : kinds < 10 ? 7 : kinds < 16 ? 6 : kinds < 45 ? 5 : kinds < 80 ? 4 : 3;
    }

    // The best match at `at` that is longer than `length`; `at` goes into the tables.
    const auto search = [&](std::size_t at, std::uint32_t length, unsigned depth) -> Found {
        const std::uint8_t* const p = base + at;
        const std::uint32_t v = load32(p);
        const auto here = std::uint16_t(at + 1);
        const std::uint32_t near = std::exchange(last3[hash(three(v), bits3)], here);
        std::uint32_t c = std::exchange(last4[hash(v, bits4)], here);
        next[at] = std::uint16_t(c);
        const std::uint32_t gone = at > kWindow ? std::uint32_t(at - kWindow) : 0;  // the places up to it are too far away
        Found best{length, 0};
        if (length < 3 && near > gone && three(load32(base + near - 1)) == three(v))
            best = {3, std::uint32_t(at + 1 - near)};
        const std::uint32_t most = std::uint32_t(std::min<std::size_t>(kMaxMatch, end - at)), enough = std::min(kNice, most);
        if (best.length >= enough)
            return best;
        // (The end of a longer match is looked at first: fewer places have it than have the first four bytes.)
        std::uint32_t tail = std::max(best.length, 3u) - 3, wanted = load32(p + tail);
        while (c > gone) {
            while (load32(base + (c - 1) + tail) != wanted) {
                c = next[c - 1];
                if (c <= gone || !--depth)
                    return best;
            }
            const std::uint8_t* const o = base + c - 1;
            if (load32(o) == v) {
                const auto l = std::uint32_t(4 + matchLength(p + 4, o + 4, most - 4));
                if (l > best.length) {
                    best = {l, std::uint32_t(p - o)};
                    if (l >= enough)
                        break;
                    tail = l - 3;
                    wanted = load32(p + tail);
                }
            }
            c = next[c - 1];
            if (!--depth)
                break;
        }
        return best;
    };

    std::size_t n = 0, at = 0, written = 0, blockFrom = 0, look = kLeastBlock;
    const auto endBlock = [&](bool last) {
        sequences[n++] = {std::uint32_t(at - written), 0, 0};
        writeBlock(blockFrom, at, n, last);
        blockFrom = written = at;
        n = 0;
        std::memset(litFreq, 0, sizeof litFreq);
        std::memset(distFreq, 0, sizeof distFreq);
        change.clear();
    };
    while (at < stop) {
        if (at >= look) {
            look = at + Change::kLook;
            if (change.changed(litFreq, at - blockFrom) && end - at >= kLeastBlock) {
                endBlock(false);
                look = at + kLeastBlock;
            }
        }
        if (n >= kBlockSequences - 1)
            endBlock(false);
        Found m = search(at, least - 1, kDepth);
        if (!m.distance || (m.length == 3 && m.distance > kFar)) {
            ++litFreq[base[at++]];
            continue;
        }
        std::size_t seen = at + 1;  // the places in the tables
        while (m.length < kNice && seen < stop) {
            // A match at the next byte that is longer by enough: this byte stays a literal.
            const Found o = search(seen++, m.length - 1, kDepth / 2);
            if (!o.distance ||
                4 * (int(o.length) - int(m.length)) + (std::countl_zero(o.distance) - std::countl_zero(m.distance)) <= 2)
                break;
            ++litFreq[base[at++]];
            m = o;
        }
        sequences[n++] = {std::uint32_t(at - written), std::uint16_t(m.length), std::uint16_t(m.distance - 1)};
        ++litFreq[257 + kLengthSlot[m.length]];
        ++distFreq[distSlot(m.distance)];
        written = at += m.length;
        for (const std::size_t to = std::min(at, stop); seen < to; ++seen) {
            const std::uint32_t v = load32(base + seen);
            const auto here = std::uint16_t(seen + 1);
            last3[hash(three(v), bits3)] = here;
            next[seen] = std::exchange(last4[hash(v, bits4)], here);
        }
    }
    while (at < end)
        ++litFreq[base[at++]];
    endBlock(true);
    bits.align();
}

}  // namespace

std::size_t deflateChains(const std::uint8_t* data, std::size_t size, std::uint8_t* out) noexcept
{
    thread_local std::unique_ptr<ChainDeflater> kept;
    if (!kept)
        kept.reset(new (std::nothrow) ChainDeflater);
    if (!kept)
        return 0;
    kept->data = data;
    kept->size = size;
    kept->bits = Bits{out};
    kept->run();
    return std::size_t(kept->bits.out - out);
}

Deflated deflateFewMatches(const std::uint8_t* data, std::size_t size, std::uint8_t* out) noexcept
{
    const std::unique_ptr<Deflater> d(new (std::nothrow) Deflater);
    if (!d)
        return {0, 0};
    d->data = data;
    d->size = size;
    d->bits.out = out;
    const std::size_t read = d->run();
    return {read, std::size_t(d->bits.out - out)};
}

}  // namespace zip::detail
