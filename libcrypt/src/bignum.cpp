// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/bignum.hpp"

#include "crypt_internal.hpp"

namespace crypto {

using detail::u64;
using detail::u8;
using detail::Wide;

namespace {

/// The words of `size` bytes (the highest byte first; not more than 8 * `words` bytes).
void loadWords(u64* out, std::size_t words, const u8* bytes, std::size_t size) noexcept
{
    for (std::size_t i = 0; i < words; ++i)
        out[i] = 0;
    for (std::size_t i = 0; i < size; ++i)
        out[i / 8] |= u64(bytes[size - 1 - i]) << (8 * (i % 8));
}

bool notLess(const u64* a, const u64* b, std::size_t words) noexcept
{
    for (std::size_t i = words; i-- > 0;) {
        if (a[i] != b[i])
            return a[i] > b[i];
    }
    return true;
}

/// out = a - b; returns the borrow.
u64 subtractWords(u64* out, const u64* a, const u64* b, std::size_t words) noexcept
{
    u64 borrow = 0;
    for (std::size_t i = 0; i < words; ++i) {
        const u64 x = a[i], y = b[i], difference = x - y - borrow;
        borrow = (x < y) | ((x == y) & borrow);
        out[i] = difference;
    }
    return borrow;
}

}  // namespace

bool BigModulus::set(const std::uint8_t* bytes, std::size_t size) noexcept
{
    words_ = bits_ = 0;
    while (size && !*bytes)
        ++bytes, --size;
    if (!size || size > BigNumber::kMaxWords * 8 || !(bytes[size - 1] & 1) || (size == 1 && bytes[0] < 3))
        return false;
    bits_ = size * 8;
    for (u8 top = bytes[0]; !(top & 0x80); top = u8(top << 1))
        --bits_;
    words_ = (size + 7) / 8;
    loadWords(modulus_.word, words_, bytes, size);

    // The inverse of the lowest word modulo 2^64 (Newton: each step doubles the count of correct bits, from 3).
    u64 inverse = modulus_.word[0];
    for (int i = 0; i < 6; ++i)
        inverse *= 2 - modulus_.word[0] * inverse;
    inverse_ = 0 - inverse;

    // R and R * R modulo the modulus: 1, doubled 64 * words_ times, and that many times again.
    BigNumber x;
    for (std::size_t i = 0; i < words_; ++i)
        x.word[i] = 0;
    x.word[0] = 1;
    for (std::size_t i = 0; i < 64 * words_; ++i)
        add(x, x, x);
    one_ = x;
    for (std::size_t i = 0; i < 64 * words_; ++i)
        add(x, x, x);
    square_ = x;
    return true;
}

bool BigModulus::read(BigNumber& out, const std::uint8_t* bytes, std::size_t size) const noexcept
{
    while (size && !*bytes)
        ++bytes, --size;
    if (size > words_ * 8)
        return false;
    loadWords(out.word, words_, bytes, size);
    if (notLess(out.word, modulus_.word, words_))
        return false;
    multiply(out, out, square_);
    return true;
}

void BigModulus::write(std::uint8_t* out, const BigNumber& a) const noexcept
{
    // A multiplication by the plain number 1 takes the residue out of the Montgomery form.
    BigNumber plain;
    for (std::size_t i = 0; i < words_; ++i)
        plain.word[i] = 0;
    plain.word[0] = 1;
    multiply(plain, a, plain);
    const std::size_t size = bytes();
    for (std::size_t i = 0; i < size; ++i)
        out[size - 1 - i] = u8(plain.word[i / 8] >> (8 * (i % 8)));
}

void BigModulus::one(BigNumber& out) const noexcept { out = one_; }

bool BigModulus::isZero(const BigNumber& a) const noexcept
{
    u64 all = 0;
    for (std::size_t i = 0; i < words_; ++i)
        all |= a.word[i];
    return all == 0;
}

bool BigModulus::equal(const BigNumber& a, const BigNumber& b) const noexcept
{
    u64 difference = 0;
    for (std::size_t i = 0; i < words_; ++i)
        difference |= a.word[i] ^ b.word[i];
    return difference == 0;
}

void BigModulus::add(BigNumber& out, const BigNumber& a, const BigNumber& b) const noexcept
{
    u64 carry = 0;
    for (std::size_t i = 0; i < words_; ++i) {
        const u64 x = a.word[i], sum = x + b.word[i], total = sum + carry;
        carry = (sum < x) | (total < sum);
        out.word[i] = total;
    }
    if (carry || notLess(out.word, modulus_.word, words_))
        subtractWords(out.word, out.word, modulus_.word, words_);
}

void BigModulus::subtract(BigNumber& out, const BigNumber& a, const BigNumber& b) const noexcept
{
    if (subtractWords(out.word, a.word, b.word, words_)) {
        u64 carry = 0;
        for (std::size_t i = 0; i < words_; ++i) {
            const u64 x = out.word[i], sum = x + modulus_.word[i], total = sum + carry;
            carry = (sum < x) | (total < sum);
            out.word[i] = total;
        }
    }
}

void BigModulus::multiply(BigNumber& out, const BigNumber& a, const BigNumber& b) const noexcept
{
    // The Montgomery product a * b / R: for each word of b, add a times that word, then add the multiple of the
    // modulus that makes the lowest word zero, and drop that word.
    u64 t[BigNumber::kMaxWords + 2];
    for (std::size_t i = 0; i < words_ + 2; ++i)
        t[i] = 0;
    for (std::size_t i = 0; i < words_; ++i) {
        u64 carry = 0;
        for (std::size_t j = 0; j < words_; ++j) {
            Wide w = Wide::mul(a.word[j], b.word[i]);
            w += t[j];
            w += carry;
            t[j] = w.low();
            carry = w.high();
        }
        u64 sum = t[words_] + carry;
        t[words_ + 1] = sum < carry;
        t[words_] = sum;

        const u64 factor = t[0] * inverse_;
        Wide w = Wide::mul(factor, modulus_.word[0]);
        w += t[0];
        carry = w.high();
        for (std::size_t j = 1; j < words_; ++j) {
            w = Wide::mul(factor, modulus_.word[j]);
            w += t[j];
            w += carry;
            t[j - 1] = w.low();
            carry = w.high();
        }
        sum = t[words_] + carry;
        t[words_ - 1] = sum;
        t[words_] = t[words_ + 1] + (sum < carry);
    }
    if (t[words_] || notLess(t, modulus_.word, words_))
        subtractWords(t, t, modulus_.word, words_);
    for (std::size_t i = 0; i < words_; ++i)
        out.word[i] = t[i];
}

void BigModulus::power(BigNumber& out, const BigNumber& base, const std::uint8_t* exponent, std::size_t size) const noexcept
{
    const BigNumber factor = base;  // `out` can be `base`
    BigNumber result = one_;
    for (std::size_t i = 0; i < size; ++i) {
        for (int bit = 7; bit >= 0; --bit) {
            multiply(result, result, result);
            if ((exponent[i] >> bit) & 1)
                multiply(result, result, factor);
        }
    }
    out = result;
}

}  // namespace crypto
