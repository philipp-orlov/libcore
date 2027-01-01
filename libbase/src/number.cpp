// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "base/number.hpp"

#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// BASE_FP_CHARCONV=0 forces the fallback (its tests do).
#ifndef BASE_FP_CHARCONV
#if defined(__cpp_lib_to_chars) && __cpp_lib_to_chars >= 201611L
#define BASE_FP_CHARCONV 1
#else
#define BASE_FP_CHARCONV 0
#endif
#endif

#include "base/classic_locale.hpp"

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

namespace base {

namespace {

// d.ddde[+-]xx -> digits and point position.
ShortestDigits fromScientific(const char* p, const char* end) noexcept {
    ShortestDigits out;
    for (; p < end && *p != 'e'; ++p)
        if (*p != '.' && out.count < static_cast<int>(sizeof out.digits))
            out.digits[out.count++] = *p;
    while (out.count > 1 && out.digits[out.count - 1] == '0')
        --out.count;
    int exponent = 0;
    if (p < end) {
        ++p;
        const bool negative = p < end && *p == '-';
        if (p < end && (*p == '-' || *p == '+'))
            ++p;
        for (; p < end; ++p)
            exponent = exponent * 10 + (*p - '0');
        if (negative)
            exponent = -exponent;
    }
    out.pointPosition = exponent + 1;
    return out;
}

#if BASE_FP_CHARCONV
ShortestDigits digitsOf(float value) noexcept {
    char buffer[kMaxShortest];
    const auto r = std::to_chars(buffer, buffer + sizeof buffer, value, std::chars_format::scientific);
    return fromScientific(buffer, r.ptr);
}
#else
ShortestDigits digitsOf(float value) noexcept {
    ClassicLocale classic;
    char buffer[kMaxShortest + 8];
    int length = 0;
    for (int precision = 0; precision < 17; ++precision) {
        length = std::snprintf(buffer, sizeof buffer, "%.*e", precision, static_cast<double>(value));
        if (std::strtof(buffer, nullptr) == value)
            break;
    }
    return fromScientific(buffer, buffer + length);
}
#endif

// How much of `text` is a number, with `sign` already skipped.
std::size_t tokenLength(std::string_view text) noexcept {
    const auto lower = [&](std::size_t i) { return i < text.size() ? char(text[i] | 0x20) : '\0'; };
    const auto digit = [&](std::size_t i) { return i < text.size() && text[i] >= '0' && text[i] <= '9'; };
    const auto word = [&](const char* w) {
        std::size_t i = 0;
        for (; w[i]; ++i)
            if (lower(i) != w[i])
                return std::size_t{0};
        return i;
    };
    if (const std::size_t n = word("infinity"))
        return n;
    if (const std::size_t n = word("inf"))
        return n;
    if (const std::size_t n = word("nan"))
        return n;
    std::size_t i = 0;
    while (digit(i))
        ++i;
    std::size_t mantissaDigits = i;
    if (i < text.size() && text[i] == '.') {
        const std::size_t point = i++;
        while (digit(i))
            ++i;
        mantissaDigits += i - point - 1;
        if (i == point + 1 && point == 0)
            return 0;
    }
    if (mantissaDigits == 0)
        return 0;
    if (lower(i) == 'e') {
        std::size_t e = i + 1;
        if (e < text.size() && (text[e] == '+' || text[e] == '-'))
            ++e;
        if (digit(e)) {
            while (digit(e))
                ++e;
            i = e;
        }
    }
    return i;
}

struct Pow10 {
    std::uint64_t high, low;
};
constexpr int kLeastPow10 = -292;
constexpr Pow10 kPow10[] = {
#include "pow10_128.inc"
};

/// The upper 64 bits of g * c / 2^64, with the last bit set when anything below them is not zero.
inline std::uint64_t roundToOdd(const Pow10& g, std::uint64_t c) noexcept {
#if defined(_MSC_VER) && !defined(__clang__)
    const std::uint64_t carry = __umulh(g.low, c);
    const std::uint64_t low = g.high * c + carry;
    const std::uint64_t high = __umulh(g.high, c) + (low < carry);
    return high | (low > 1);
#else
    __extension__ typedef unsigned __int128 U128;
    const U128 low = static_cast<U128>(g.low) * c;
    const U128 y = static_cast<U128>(g.high) * c + (low >> 64);
    return static_cast<std::uint64_t>(y >> 64) | (static_cast<std::uint64_t>(y) > 1);
#endif
}
inline int floorLog10Pow2(int e) noexcept { return (e * 1262611) >> 22; }
inline int floorLog2Pow10(int e) noexcept { return (e * 1741647) >> 19; }

struct Decimal {
    std::uint64_t digits;
    int exponent;
};

/// Raffaello Giulietti, "The Schubfach way to render doubles": of the shortest decimals that read back as `value`, the
/// one next to it. (It may end in zeros.)
Decimal shortestDecimal(double value) noexcept {
    std::uint64_t bits;
    std::memcpy(&bits, &value, sizeof bits);
    const std::uint64_t fraction = bits & ((std::uint64_t{1} << 52) - 1);
    const int biased = static_cast<int>((bits >> 52) & 0x7FF);
    std::uint64_t c = fraction;
    int q = 1 - 1075;
    if (biased != 0) {
        c |= std::uint64_t{1} << 52;
        q = biased - 1075;
        if (q <= 0 && q > -53 && (c & ((std::uint64_t{1} << -q) - 1)) == 0)
            return {c >> -q, 0};  // a whole number
    }
    const std::uint64_t odd = c & 1;
    const bool closerBelow = fraction == 0 && biased > 1;  // a power of two: the double below it is at half the distance
    const int k = closerBelow ? (q * 1262611 - 524031) >> 22 : floorLog10Pow2(q);
    const int h = q + floorLog2Pow10(-k) + 1;
    const Pow10& g = kPow10[-k - kLeastPow10];
    // Four times the bounds of what reads as `value`, and four times `value`, in units of 10^k.
    const std::uint64_t lower = roundToOdd(g, (4 * c - 2 + closerBelow) << h) + odd;
    const std::uint64_t middle = roundToOdd(g, (4 * c) << h);
    const std::uint64_t upper = roundToOdd(g, (4 * c + 2) << h) - odd;
    const std::uint64_t s = middle / 4;
    if (s >= 10) {
        const std::uint64_t tens = s / 10;
        const bool down = lower <= 40 * tens, up = 40 * tens + 40 <= upper;
        if (down != up)
            return {tens + up, k + 1};
    }
    const bool down = lower <= 4 * s, up = 4 * s + 4 <= upper;
    if (down != up)
        return {s + up, k};
    const std::uint64_t half = 4 * s + 2;
    return {s + (middle > half || (middle == half && (s & 1))), k};
}

}  // namespace

ShortestDigits shortestDigits(double value) noexcept {
    Decimal d = shortestDecimal(value);
    while (d.digits % 10 == 0) {
        d.digits /= 10;
        ++d.exponent;
    }
    ShortestDigits out;
    char buffer[20];
    char* const end = buffer + sizeof buffer;
    char* p = end;
    do {
        *--p = static_cast<char>('0' + d.digits % 10);
        d.digits /= 10;
    } while (d.digits);
    out.count = static_cast<int>(end - p);
    std::memcpy(out.digits, p, static_cast<std::size_t>(out.count));
    out.pointPosition = out.count + d.exponent;
    return out;
}
ShortestDigits shortestDigits(float value) noexcept { return digitsOf(value); }

std::size_t formatShortest(double value, char* out) noexcept {
#if BASE_FP_CHARCONV
    return static_cast<std::size_t>(std::to_chars(out, out + kMaxShortest, value).ptr - out);
#else
    // The fewest %g digits that read back as the same double, as to_chars would choose (5e-324, not %.17g's
    // 4.9406564584124654e-324).
    ClassicLocale classic;
    char buffer[kMaxShortest + 8];
    const int length = std::snprintf(buffer, sizeof buffer, "%.*g", value == 0 ? 1 : shortestDigits(std::fabs(value)).count, value);
    std::memcpy(out, buffer, static_cast<std::size_t>(length));
    return static_cast<std::size_t>(length);
#endif
}

ParsedDouble parseDouble(std::string_view text) {
    ParsedDouble out;
    const std::size_t signBytes = !text.empty() && (text[0] == '-' || text[0] == '+') ? 1 : 0;
    const std::size_t length = tokenLength(text.substr(signBytes));
    if (length == 0)
        return out;
    out.consumed = signBytes + length;
#if BASE_FP_CHARCONV
    // from_chars takes '-' but not '+'.
    const char* first = text.data() + (text[0] == '+' ? 1 : 0);
    const char* last = text.data() + out.consumed;
    const auto r = std::from_chars(first, last, out.value);
    if (r.ec == std::errc() && r.ptr == last)
        return out;
#endif
    // The fallback, and the out-of-range numbers from_chars reports without a value.
    char small[128];
    std::string large;
    const char* token = small;
    if (out.consumed < sizeof small) {
        std::memcpy(small, text.data(), out.consumed);
        small[out.consumed] = '\0';
    } else {
        large.assign(text.data(), out.consumed);
        token = large.c_str();
    }
    // In every build: strtod takes its decimal point from LC_NUMERIC, and would stop at the '.' of "1.5e999".
    ClassicLocale classic;
    errno = 0;
    out.value = std::strtod(token, nullptr);
    // ERANGE also flags a subnormal result, which from_chars accepts; only an underflow to zero and an overflow count.
    out.outOfRange = errno == ERANGE && (out.value == 0 || std::isinf(out.value));
    return out;
}

}  // namespace base
