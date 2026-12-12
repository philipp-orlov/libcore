// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// HMAC against RFC 4231 (test cases 1, 2 and 6) and a key of one whole block. Python's hmac module made the SHA-1
// and SHA-384 values and the last row.
#include <string>

#include "crypt/hmac.hpp"
#include "crypt_test.hpp"
#include "hash/digests.hpp"
#include "mini_test.hpp"

using crypt_test::hex;

namespace {

struct Row
{
    const char *sha256, *sha512, *sha1, *sha384;
};

const Row kRows[] = {
    {"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
     "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
     "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
     "b617318655057264e28bc0b6fb378c8ef146be00",
     "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec6"
     "82aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"},
    {"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
     "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
     "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
     "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
     "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47"
     "e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"},
    {"60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
     "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
     "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
     "90d0dace1c1bdc957339307803160335bde6df2b",
     "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f"
     "3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"},
    {"34bfb18a98db3b075937907573ac1b716dd9b0b45acf1a9854a3fa699839c5ec",
     "f9712e1e30d73fefc78c60cf0999ae09703d0813298cc4a21d2074e80567ecb2"
     "1462640d54d46be416ba7ded5627982a650a03e93ebba8d48c44dafeddcab7fc",
     "2a6ad70cca547123e53352f8b0c4a9ab8ccf0e3a",
     "e452fd4a853a85adfe66d31af3e3d37f8646d8cfc9378408"
     "e571898b43ae46f50a9b81033acadd2b35ae89201d424b7c"},
};

template <class Digest>
std::string mac(const std::string& key, const std::string& message, const Digest& empty = Digest())
{
    std::uint8_t out[64];
    crypto::Hmac<Digest> whole(key.data(), key.size(), empty);
    whole.update(message.data(), message.size());
    whole.finish(out);
    const std::string result = hex(out, empty.digestBytes());

    // The same in two parts, through a copy.
    crypto::Hmac<Digest> first(key.data(), key.size(), empty);
    first.update(message.data(), message.size() / 2);
    crypto::Hmac<Digest> second = first;
    second.update(message.data() + message.size() / 2, message.size() - message.size() / 2);
    second.finish(out);
    CHECK_EQ(hex(out, empty.digestBytes()), result);
    return result;
}

}  // namespace

TEST(rfc4231)
{
    const std::string keys[] = {std::string(20, '\x0b'), "Jefe", std::string(131, '\xaa'), std::string(128, '\xaa')};
    const std::string messages[] = {"Hi There", "what do ya want for nothing?",
                                    "Test Using Larger Than Block-Size Key - Hash Key First", "key of one SHA-512 block"};
    for (int i = 0; i < 4; ++i) {
        CHECK_EQ(mac<hash::Sha256>(keys[i], messages[i]), std::string(kRows[i].sha256));
        CHECK_EQ(mac<hash::Sha512>(keys[i], messages[i]), std::string(kRows[i].sha512));
        CHECK_EQ(mac<hash::Sha1>(keys[i], messages[i]), std::string(kRows[i].sha1));
        CHECK_EQ(mac<hash::Sha512>(keys[i], messages[i], hash::Sha512(48)), std::string(kRows[i].sha384));
    }
}

int main() { return tst::runAll("crypt_hmac"); }
