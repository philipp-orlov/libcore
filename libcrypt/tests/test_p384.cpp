// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// p384Verify against signatures of the openssl program. The Wycheproof test has the special cases of the arithmetic.
#include <string>

#include "crypt/p384.hpp"
#include "crypt_test.hpp"
#include "mini_test.hpp"

using crypt_test::Bytes;
using crypt_test::unhex;

namespace {

bool verify(const Bytes& key, const std::string& message, const Bytes& r, const Bytes& s)
{
    return crypto::p384Verify(key.data(), message.data(), message.size(), r.data(), r.size(), s.data(), s.size());
}

}  // namespace

TEST(signatures)
{
    // A row: the public key, the message, r, s.
    const char* const rows[][4] = {
        {"042928621c91c59ce875fe8ca13a1953a0b6c536dc796a8ffde096c563d591d747a2441e2880358205db3283f3bd17db3936"
         "941555dc2fee8e5a7e3f048c9ac23e1917c23a90da82cc69b248838f8906661e0ef0bb417d8a7cc712cf8b55d61ba0",
         "libcrypt p384 test 0",
         "c391c8bb8d7eeeb2fdcbc56a63339a184d957c99a49d24f3dfaf866ddac2b97451cf363eeb310acfb82e7827c2548802",
         "85dd0b800635efbcc8e1d313daefe6510686953412a3fb5efb148a1d756158aaf1071139becaf4ea39ae541def866188"},
        {"0446e13580a9dea4d4d0f74d0259aa00ebd16a6ffac6ebb79aadf56d3f3bcb00b61dc1c32ab2063d614e1dda5b5ba052c4fd"
         "36b6eec61326ad68e273c4981593c4172a357caaf59259e0a369fa5c3c16bae8f8cdf1d6262eb03fb316a505f2409c",
         "libcrypt p384 test 1",
         "c39ed0d4f7c12ab647eaa31d1dab50f67ca00a1f475bd7706a9deff078b54407aae2ad1a56481b3e465baffd2b913d84",
         "f2ff5d3ba5859ab08b8f754294963e88338b7df68de3e1979a4aef51359933d63f4aea4638dd9047555f92d6bfbdc650"},
        {"04ab9cd8ad8ee38d144eddfd9c86dfb9ffcca372fe2de043ac16a50d00f8649f23e6bf6dccaae16004dd748078583ccd1cd7"
         "9c1b2e1ec1c84a168bee2caab9fb240fc5349e16d7b9c7f1a26bc30ac5b636a7b077f4103c016f941b681b3e4f4837",
         "libcrypt p384 test 2",
         "d0928b5c352edc2e3783036e8ad894bd472001a917a1fad452382a7e420deeb7923fd593a752cb0a932350b7884ef5b7",
         "df01978251fe825b02db505b572ca83661f55e3062769c5c38b35fe43435e7c02cc7a35669a63527212a232db9337f05"},
    };
    const Bytes order = unhex("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
    for (const auto& row : rows) {
        const Bytes key = unhex(row[0]), r = unhex(row[2]), s = unhex(row[3]);
        const std::string message = row[1];
        CHECK_EQ(key.size(), crypto::kP384PointBytes);
        CHECK(verify(key, message, r, s));
        // Zero bytes before a number change nothing.
        Bytes padded(3, 0);
        padded.insert(padded.end(), r.begin(), r.end());
        CHECK(verify(key, message, padded, s));

        CHECK(!verify(key, message + "x", r, s));
        CHECK(!verify(key, message, s, r));
        Bytes changed = r;
        changed.back() ^= 1;
        CHECK(!verify(key, message, changed, s));
        changed = s;
        changed[changed.size() / 2] ^= 0x10;
        CHECK(!verify(key, message, r, changed));
        // r and s must be in 1 to the group order - 1.
        CHECK(!verify(key, message, Bytes(1, 0), s));
        CHECK(!verify(key, message, r, Bytes(1, 0)));
        CHECK(!verify(key, message, order, s));
        CHECK(!verify(key, message, r, order));
        // A point that is not on the curve, and a key that is not in the uncompressed form.
        Bytes off = key;
        off.back() ^= 1;
        CHECK(!verify(off, message, r, s));
        off = key;
        off[0] = 3;
        CHECK(!verify(off, message, r, s));
    }
}

int main() { return tst::runAll("crypt_p384"); }
