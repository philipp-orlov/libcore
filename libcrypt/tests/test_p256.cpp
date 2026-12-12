// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// p256Verify against signatures of Python's cryptography module (OpenSSL) and the example of RFC 6979 A.2.5. The
// Wycheproof test has the special cases of the arithmetic.
#include <string>

#include "crypt/p256.hpp"
#include "crypt_test.hpp"
#include "mini_test.hpp"

using crypt_test::Bytes;
using crypt_test::unhex;

namespace {

bool verify(const Bytes& key, const std::string& message, const Bytes& r, const Bytes& s)
{
    return crypto::p256Verify(key.data(), message.data(), message.size(), r.data(), r.size(), s.data(), s.size());
}

}  // namespace

TEST(signatures)
{
    // A row: the public key, the message, r, s.
    const char* const rows[][4] = {
        // RFC 6979 A.2.5, SHA-256, the message "sample".
        {"0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
         "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
         "sample", "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
         "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"},
        {"0408e8e943caf742f5faf2fd4c3ce49d1c4458d590ea9ca5bb050e5967d550d4e4b617f33e1679403625622dece719888952"
         "80ec3dc3c9e717431df6d2eae32861",
         "libcrypt p256 test 0", "21960e354148fc09ad8e155b919516edf981480d2f43b6a0df0ac41675d15a23",
         "8b5138483aa9fabfe72cc235a550a2bc2eca75808de395bf17e1ad5d1a826adb"},
        {"04a7ec091c6e0353624989a8ec2564c418f359d05e715f9356ed4a60fa9b8b4c57e0378c8748cbf1431d52893eb53ead608e"
         "37019369a618510d4194d6815eae20",
         "libcrypt p256 test 1", "9d369ce922ad9da3e9c3757156706bdf141ccf1440ff4bd36b87c5a1d698fdb5",
         "bd2d7877a161f6363b55bc7e7527b2950e78effd58aa09811ad4b24bd6e26b45"},
        {"04d67a65042c3609d8c76b062b48c011cfac12c89eb020f5bed3fe54fc6a7e85cca339e11737d29b5e9ded7a1e71f70e5a80"
         "b10e1b453768f2500e81b632243e6f",
         "libcrypt p256 test 2", "2bee533d383a819b7fc0a1bf3b6eae803904ceb7c7de101bc04b7cb36d78e737",
         "4a316eddddf34f4eed4d8eb23f20b561bb4ce2a4dc74e5f5415ed54941ac6684"},
        {"0437ff5ba0be6c0125fc6a907b25f4a568456b2013227ba685d1bc511181eff0a603e4779de1ff5066c2e178ac28957c5c39"
         "d6ea1c4b5ae791627863b804e86959",
         "libcrypt p256 test 3", "ea2eb513748a1d30ad513167159bec13a9182968e321a5f61c6a598548456305",
         "4895a213cdb6dc2dfade67b01ab68e86685a417d7e0cae44d2b44c585214c2f5"},
    };
    const Bytes order = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    for (const auto& row : rows) {
        const Bytes key = unhex(row[0]), r = unhex(row[2]), s = unhex(row[3]);
        const std::string message = row[1];
        CHECK(verify(key, message, r, s));
        CHECK(!verify(key, message + "x", r, s));
        CHECK(!verify(key, message, s, r));
        // Zero bytes before a number: the SSH form.
        Bytes r0 = r, s0 = s;
        r0.insert(r0.begin(), 0);
        s0.insert(s0.begin(), 3, 0);
        CHECK(verify(key, message, r0, s0));
        for (std::size_t at : {std::size_t(0), std::size_t(15), r.size() - 1}) {
            Bytes bad = r;
            bad[at] ^= 4;
            CHECK(!verify(key, message, bad, s));
            bad = s;
            bad[at] ^= 4;
            CHECK(!verify(key, message, r, bad));
        }
        // 0, the group order, and a number that is too long.
        const Bytes zero(32, 0), nothing, large(33, 1);
        CHECK(!verify(key, message, zero, s));
        CHECK(!verify(key, message, r, zero));
        CHECK(!verify(key, message, nothing, s));
        CHECK(!verify(key, message, order, s));
        CHECK(!verify(key, message, r, order));
        CHECK(!verify(key, message, large, s));
        // A public key that is not on the curve, the compressed form, and coordinates that are not below the prime.
        Bytes off = key;
        off[64] ^= 1;
        CHECK(!verify(off, message, r, s));
        off = key;
        off[0] = 2;
        CHECK(!verify(off, message, r, s));
        const Bytes high(65, 0xff);
        Bytes point = high;
        point[0] = 4;
        CHECK(!verify(point, message, r, s));
        // Another key.
        CHECK(!verify(unhex(rows[(&row - rows + 1) % 5][0]), message, r, s));
    }
}

int main()
{
    return tst::runAll("crypt_p256");
}
