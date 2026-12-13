// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// p521Verify against signatures of the openssl program. The Wycheproof test has the special cases of the arithmetic.
#include <string>

#include "crypt/p521.hpp"
#include "crypt_test.hpp"
#include "mini_test.hpp"

using crypt_test::Bytes;
using crypt_test::unhex;

namespace {

bool verify(const Bytes& key, const std::string& message, const Bytes& r, const Bytes& s)
{
    return crypto::p521Verify(key.data(), message.data(), message.size(), r.data(), r.size(), s.data(), s.size());
}

}  // namespace

TEST(signatures)
{
    // A row: the public key, the message, r, s.
    const char* const rows[][4] = {
        {"0400ebb945823245426b26ef98346acb06cf944ec9eb0a2df975316c5101de6fd62ce094ae140bfb9be11d37ea64ada07b29"
         "8a4aa92e825dafccdfa8ec4e6e0388260401ef9f032c531a3ba3d1adbc1b6ea71650331f91d58c69fe69b3b67d767a0f4733"
         "db77bf04814ae75e26ddc222bfecebc1b72eb5af708a70ed1e85d0a89871506d3d",
         "libcrypt p521 test 0",
         "01aa86997a1d424761c1e929c477603639f99d66a5df4fd2e1eccdba2e633c6e7984a423650d6e2338d1c9d9a3415b07be3c"
         "328c9f98031a4b89eb584ae3e60215ce",
         "01029129ec136959e2a711ff88155497c4e671b174f20ac9105cc6e0865346da5f9eda82a602b546989f16645f8190b024f7"
         "d961a6408e0706edaa598981b102b290"},
        {"0401ace93a822dd92f1d9a15357d5691a9187cba6f509cab9b535ce9a7b5ab598c75f83841aa03cb965ef5ded4f1130c68dc"
         "733c6ccba96fef865a8a710cf395a317f30154bb45d421fcad321460cd4590762ed637f52234cdef522d6273ba2a75042544"
         "3fc67c6df10f00bf8a41559f9c24e8d84ddb82ac9d6a8cc3b95c866515feb0502e",
         "libcrypt p521 test 1",
         "01a9212d59f69b9e4a5fcf0a0325f438162bf78885cbc86beb3996693ebc9b26357c5fd0362952a9d77cff9255e94f6df225"
         "ae92329022ad66dd09d40daf88e897d6",
         "01970a8e023e6d96ecdb06873cf61a96c74b5ba50fc40b7ad25610a16eac7f9209c4e8a5162d33ba6b9583ead8b04a8377c9"
         "218f3e10c399e1cb6c9b05c1f7b3ee91"},
        {"0401016aa95ed8972ef503bbcb3b472dbe347f2a1893987317d85a7613f81d25d91cbb670a6476000b778012b9c7aa6ee309"
         "7fa173d9257cffe3d4c73719389185d948013d6f029a710a1a749d967ba4b48608e791c60dd0ae1583b9ef0a8049b56a707c"
         "a82aa4262b0fdc2b1ed7a916896db9700b660bde99df5770fbf53f47f8cee37bf9",
         "libcrypt p521 test 2",
         "011b181e5c5d3638c3e15c03d8f7d3101ad4e9006ba73959b927ecbd3144073626538f7b565085ee2116a0d5e16ffecff569"
         "a02ab748e63f3cca3dc476d7c673ef2a",
         "012c57ef3cdda16be44b00dd5755a04b60ad3aa2751b0abbdc839f15bd4374acd22ef00e755fa695453b4e7b16de37c9fc36"
         "452224b629fea0f3962af0a1b5c97bb2"},
    };
    const Bytes order = unhex("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d0"
                              "3bb5c9b8899c47aebb6fb71e91386409");
    for (const auto& row : rows) {
        const Bytes key = unhex(row[0]), r = unhex(row[2]), s = unhex(row[3]);
        const std::string message = row[1];
        CHECK_EQ(key.size(), crypto::kP521PointBytes);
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

int main() { return tst::runAll("crypt_p521"); }
