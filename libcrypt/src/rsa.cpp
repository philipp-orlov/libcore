// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "crypt/rsa.hpp"

#include <cstring>

#include "crypt/bignum.hpp"
#include "crypt/random.hpp"
#include "hash/digests.hpp"

namespace crypto {

namespace {

// The DigestInfo of RFC 8017 section 9.2, before the digest.
const std::uint8_t kSha256Info[] = {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
const std::uint8_t kSha512Info[] = {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                    0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40};

}  // namespace

bool rsaVerify(const std::uint8_t* modulus, std::size_t modulusSize, const std::uint8_t* exponent,
               std::size_t exponentSize, RsaDigest digest, const void* message, std::size_t messageSize,
               const std::uint8_t* signature, std::size_t signatureSize) noexcept
{
    while (exponentSize && !*exponent)
        ++exponent, --exponentSize;
    if (!exponentSize || exponentSize > 8 || !(exponent[exponentSize - 1] & 1) || (exponentSize == 1 && exponent[0] < 3))
        return false;
    BigModulus n;
    if (!n.set(modulus, modulusSize) || n.bits() < kRsaMinBits || n.bits() > kRsaMaxBits)
        return false;
    const std::size_t size = n.bytes();
    BigNumber s;
    if (signatureSize != size || !n.read(s, signature, signatureSize))
        return false;
    n.power(s, s, exponent, exponentSize);
    std::uint8_t found[kRsaMaxBits / 8];
    n.write(found, s);

    // The one correct encoded message: 00 01, bytes of FF, 00, the DigestInfo, the digest. The comparison with it
    // refuses each other padding.
    std::uint8_t expected[kRsaMaxBits / 8];
    const bool sha256 = digest == RsaDigest::Sha256;
    const std::size_t infoSize = sizeof kSha256Info, digestSize = sha256 ? 32 : 64;
    const std::size_t fill = size - 3 - infoSize - digestSize;  // 2048 bits and more: not less than 170 bytes
    expected[0] = 0;
    expected[1] = 1;
    std::memset(expected + 2, 0xff, fill);
    expected[2 + fill] = 0;
    std::memcpy(expected + 3 + fill, sha256 ? kSha256Info : kSha512Info, infoSize);
    if (sha256) {
        hash::Sha256 h;
        h.update(message, messageSize);
        h.finish(expected + size - digestSize);
    } else {
        hash::Sha512 h;
        h.update(message, messageSize);
        h.finish(expected + size - digestSize);
    }
    return equalConstantTime(found, expected, size);
}

}  // namespace crypto
