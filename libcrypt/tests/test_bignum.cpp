// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// BigModulus against values of Python's integers, and against plain arithmetic for each pair of residues of a small
// modulus.
#include <string>

#include "crypt/bignum.hpp"
#include "crypt_test.hpp"
#include "mini_test.hpp"

using crypt_test::Bytes;
using crypt_test::hex;
using crypt_test::unhex;

namespace {

std::string text(const crypto::BigModulus& m, const crypto::BigNumber& a)
{
    Bytes out(m.bytes());
    m.write(out.data(), a);
    return hex(out);
}

/// `value` with zero bytes before it, as long as the modulus.
std::string padded(const crypto::BigModulus& m, const char* value)
{
    const std::string digits(value);
    return std::string(m.bytes() * 2 - digits.size(), '0') + digits;
}

}  // namespace

TEST(values)
{
    // A row: the modulus, a, b, an exponent, a + b, a - b, a * b, a to the exponent.
    const char* const rows[][8] = {
        {"9f",
         "41",
         "5b",
         "3cb0c11fdecb91ce37",
         "9c",
         "85",
         "20",
         "7d"},
        {"bd69fe29d76d4331",
         "076ce2ef87b0b125",
         "77330bdbd7210dff",
         "0ff17fd374c6a53877",
         "7e9feecb5ed1bf24",
         "4da3d53d87fce657",
         "70da21840ea460d2",
         "0361f7d76cb5d790"},
        {"010d464138a6233255",
         "1cfb10f62827688d",
         "de5271007814e8a2",
         "068b33e968617959ce",
         "fb4d81f6a03c512f",
         "4beee12e5635b240",
         "fb3118085d3b86c9",
         "fb2fb9b19e2b4e19"},
        {"bb2edb20035b73993fd4235992edcf45",
         "2e9c82b1478c281d687c966c377b9aa2",
         "63b229f1c4069545de11cc9dea959c21",
         "33c30d8b7628dbd25e",
         "924eaca30b92bd63468e630a221136c3",
         "861933df86e10670ca3eed27dfd3cdc6",
         "4f093691f8ca0903fe4d7d724ccb72c9",
         "34d91c4134e9d41ef8013402b7fa23f5"},
        {"403a289821da8978206f5c6671e0c07e9e115e4b9e30691c238642ea126a1e49",
         "2e3b78c50585a01c4c7d6df0621aef57e4cc4132f7108e96f770c2263266aa3b",
         "2692ef5954f46a6910acff0043892dfc254cb864ef901b932a7c18806a375391",
         "259a656aafd1412584",
         "14943f86389f810d3cbb108a33c35cd56c079b4c4870410dfe6697bc8a33df83",
         "07a8896bb09135b33bd06ef01e91c15bbf7f88ce07807303ccf4a9a5c82f56aa",
         "2b6c2be411e0cf0965ad4c018fabdc1a3eada41add2d952382defa4a7550d187",
         "19e139d65ab29e7ee969aad5cfad9619d705fe9519ea3fbda8523b0f6f46d0c5"},
        {"016878f845f57b3120df2f4d4c8650d7d13fb24891917b121dc54e5a3a26d18a669a5af84e6b4f59672710e6d8e6568068b9"
         "b52a43abad8d194a9892139600ddb74d",
         "c05dbe44096b384309c9a937a68c8f95ef04a012e8677fd139d84a1d3a5b8e8fb2bff29101f3001cee05da8467f06313fff9"
         "a01fe8419521fe0e979cf32d1634b4",
         "97dc14ed575e0730b3cc170c31c7eec61bbf9703c096fabb7b1ba95a54767d5274c68deb5d403a960a8652dbd0e488b6c85a"
         "d3ba328332f05a5829681876531737",
         "3c6ed78f5d0960afe9",
         "015839d33160c93f73bd95c043d8547e5c0ac43716a8fe7a8cb4f3f3778ed20be22786807c5f333ab2f88c2d6038d4ebcac8"
         "5473da1ac4c8125866c1050ba3694beb",
         "2881a956b20d311255fd922b74c4a0cfd345090f27d08515bebca0c2e5e5113d3df964a5a4b2c586e37f87a8970bda5d379e"
         "cc65b5be6231a3b66e34dab6c31d7d",
         "014884f44d2da0045f3d7433321647fb3e891fd4f769ed329c42d4c10e2c08a7b493a9264b722b406878a39f57b8dbee3147"
         "2b31db50c57ae39a0e088ae7d32e138b",
         "01621c60fbd399e2d4601001597443407c5887781d43197179db7efb93e216ce8b381329be21aee15ff41a5f14f50e9a6619"
         "292d741f5de5b507985f5ee25d92a2a1"},
        {"8c6dea3db85a5cd22959fea37bd9e8a1ff297d0e4f2e84fcb06dbee0b89c4e56261c374ba07657d61404ab1ecc7c6d812d6f"
         "2efc4e613a365119cdccaf9b74f84ffcbf4217921e6c8b8e8f4eb3de08f9ec9837044692ba035707967025f02628eb07c30d"
         "5cd5061c9c5f319e834c1b69573ac59a355f2af41757905efa749693",
         "4a807546462731417aa286ac5154ef5fbac0d757b057c1627cf7fcf6f5cb2afc741b324d85ae8770f9dba1db2b56955dda2d"
         "3b3d9ed2aa0cffd21f09ec08693c7401f5ce2425d75a4b78dc3d6baf71d7d8407b1a0f0b97522634f16f5f7cc5d86f3f0240"
         "2b37d8171b4c24c269f0441ec9bafe62e580c35ea161d90921fdac3a",
         "8782d4d52450d1c384a4c93f559741e7f4de438f5d411b0df9e324de73250c60b036d9ddddf1d79fdeb280e62c273105d7c6"
         "f4e2ec1e07d7599c8f1c68916d08d4042c36f000feb0bce240c658780d0aa4e15158461cb6e0590ef5945b48368ecc3136d8"
         "ac738c8ca5be6d6b8016e14dd111eb3749f088d476832b6246103a2b",
         "0c2a8a49f0faeeb40c",
         "45955fddb21da632d5ed51482b1248a5b0759dd8be6a5773c66d62f4b053e906fe35d4dfc32a073ac48977a28b0158e28485"
         "01243c8f77ae0854e059a4fe614cf80962c2fc94b79e7ccc8db5104975e89089956e0e95942f283c509394d4d63e5068760b"
         "7ad65e8724ab608f66bb0a03439223fffa12213f008d740c6d994fd2",
         "4f6b8aaeda30bc501f57bc1077979619c50c10d6a2452b51338296f93b426cf1ea008fbb483307a72f2dcc13cbabd1d92fd5"
         "75570115dc6bf74f5dba3312712beffa88d94bb6f7161a252ac5c7156dc71ff760c60f819a75242d924b2a24b5728e158e74"
         "db9951a711ece8f56d257e3a4fe3d8c5d0ef657e42363e05d66208a2",
         "71cf34e3bc4bdfcfd9d0e0e1926eea2b39d92d0991d6c7fd56f25cc6c3b7a2d63ab4ba36760a1f91ca1c49a763747b02a4f3"
         "7fbdd3deb9d5fac1d0ed7c497ad853ec0e6ff0d2e9ca1d3fbfab9eba8f9622fb441b757597329f891fefaa65c52956c3f070"
         "29f3625aaa217ab2da26d3cb091267899b3129c43179e51a3c6e4fd1",
         "0405a271a04371dc9168a256877495cce0564f10e9a2abc4da89cbecbdfc790a632b44de41afa64e95046b2576240cb61f9c"
         "61c3749e708ff9741d247437cc3448cba4ed541aaf1feb9c4a6e77ed68e97419299b308223b14d70a9c13537c340adecb3f7"
         "b12e37efff62de65f97d55c6b119b2cc5af57a1029373389ecd47fe6"},
        {"d9e1adc4771fe0ac6a5d89bd0920da718c5ebf8731800c217b8fba722e79e0d7f7cd9231513de7811c5f4755222ed171e44d"
         "a6a60ddc50fb2a6e4bd639eb08e4fad18c6a78b9d3d6fc8931500ab772dcb7ed25daa18061082e376b8baf9ae4aac24da336"
         "3812e2992e45282aa66e12779fc32bb570e9dc059621787d28f745873212c44f07123c8dfefaf558b86d152d454cfe2ba309"
         "b1a6ddfc1c08c6530cc38d9f07119fad3bf44d7b86616bb906c9efb9f2c6aa61e4888436682694b24700efac6de6c7c66f53"
         "9de552dd2bfcd6866aa87c09baf87131abbd5e94b83d5f7b142ea4cdb101446a4869650e7a2c54a0da963a45eff83f045cad"
         "ed41d62cbf25",
         "a962740fe4ba40d5d23c694059e2be571740b6ae9bcddba3220b2d2df7cea56e32fbfa70f50be2717a1eb92d9059129e61fb"
         "aa7b988f5e8828226f9c24617bfa77ac435f5e93cc5789d3a4b7a46d8bd9905d11ddd0201a4168c422a76b4a439921109d0d"
         "d18aa8665a03a612f5532e9c4b0e9e7f94b59db0f37b7afb56e12b56833ce1378b93983c4b978eaf18463b8a4d27667d9d12"
         "89458cc8678b093b5dd5f6e0ff055fb693a68c181ea8d4d4ab0bb058d2ee1d7584adddcc78de68f8886fdb194b90474d9d8e"
         "f3bd423e67c6b46259bbb436002b4b4c5fbf2e16e736f4fcb7cfd8913ce3808e345158db971503bd126d15699c9e8752a99b"
         "2c28615b43f3",
         "7af4b7ac03614a8b64739895d3a9833022edbf31c81de77b0a3be6624b08ce113ed91bb971871853f5f904149f26dab2a8f9"
         "9dd11f33ebee06161d017a18755f24aebf1649516704edf6a1997de3a31c4eb78fc5fbf98bb8f1f70efb51b3fb3605092dfd"
         "6a5daa44404602d07f0de0a14d0167e9fb218ac1bdb3e4fa4283de5c980d23d2988700ad28b604bfe9eb5755dadef4e7f60d"
         "36266246b75961394c10b5530d8ef8f2c9447ac569924a9f63967e50219339f125a5fa07ba826e82d4256de01c196037983b"
         "907599c8e42b0ae6e06248b4a1240c23535005d32404f2668a17aa7b9d7ba71eea9e2de890d90e5a53777fec1ba0895d61c1"
         "2c05003e181a",
         "118f70d46588562827",
         "4a757df770fbaab4cc527819246b6715adcfb659326bb6fcb0b7591e145d92a77a0783f91555134453b875ed0d511bdf26a7"
         "a1a6a9e6f97b03ca40c7648ee874a189760b2f2b5f857b4115011799bc1927277bc92a9944f22c83c6170d635a2463cc27d5"
         "03d570116c0480b8cdf2fcc5f84cdab41eed4c6d1b0de778706dc42be93740bb1d085c5b75529e1649c47db2e2b95d39f016"
         "0dc5111302dba4219d231e950582b8fc20f6b96201d9b3bb07d83eef01baad04c5cb539dcb3a42c91594594cf9c2dfbec676"
         "e64d892a1ff4e8c2cf7580e0e656e63e0751d55552fe87e82db8de3f295de342d68621b5adc1bd768b4e5b0fc846d1abaeae"
         "6aeb8b6c9ce8",
         "2e6dbc63e158f64a6dc8d0aa86393b26f452f77cd3aff42817cf46cbacc5d75cf422deb78384ca1d8425b518f13237ebb902"
         "0caa795b729a220c529aaa49069b52fd8449154265529bdd031e2689e8bd41a58217d4268e8876cd13ac199648631c076f10"
         "672cfe2219bda34276454dfafe0d3695999412ef35c79601145d4cf9eb2fbd64f30c978f22e189ef2e5ae43472487195a705"
         "531f2a81b031a80211c5418df17666c3ca621152b5168a3547753208b15ae3845f07e3c4be5bfa75b44a6d392f76e7160553"
         "6347a875839ba97b79596b815f073f290c6f2843c33202962db82e159f67d96f49b32af3063bf562bef5957d80fdfdf547da"
         "0023611d2bd9",
         "131fdb6f087fe46a7bf6066f71b98128dfe286c74767586245311ed0373057b4ad7e88b12a38144b03c6155529a9b36e20b8"
         "6a4cf95103cf2ac9a572a2cdc7c127ba4c01b6c32f14b9cb0d545874875b4b74e2225150c67795d957877c6d83752441dc70"
         "8f0a590daa4a72b3fffdbac56df96f8e4eee4ce17d2cfef1f306050c8b62061aa9b879937da6e89e7a4eb3c84308da3fa687"
         "053126e5d9b8c0ae1c73fbe8a060cc6f2291abddb706699f48b363233b87c8a335fe3310fd31c5b525864fdde90c796fbf44"
         "d7d1ec2a568e1757d2bc519419e1a29f1c54d6c2b3a9450fc3370acdb5f66149f585ead745c1014deaa832ff6df8e84ca71c"
         "0775f62c14ab",
         "22fc9af584becba8cbe103fd83acb905cef69bad48b284f0fd2fd1e4ebd0bb2124d48099ddb31c70ecc434a148487068537a"
         "616ec7f58d767008fcedf68a96a8cf5ae8912331b4aa6f04cd8aaa022fc3615745d118ea564eaa27d799f7f2327d9f3a385a"
         "ee0070f44fc1d0c88e3ea23be472b23dc2ac663d1a76d65f247a2d3100ab47368b29e9a520876a47e74fc6db7b9ea478f654"
         "886e58a1f7f09b19395137fb5a233d4adc9a0d2fc4f56e344fc113efdb6eb2066b5ceb1848bceb77ceaf160b00be6fd9f675"
         "60c7a3cb8d5060830c232067f2d1fce9621d55819ece021c05c2fc89ea0deddfe647912283e6ad5d342d31eb9b1cc33060dc"
         "9adceed4ef5f"},
        {"ffffffffffffffffffffffffffffff61",
         "ffffffffffffffffffffffffffffff60",
         "ffffffffffffffffffffffffffffff60",
         "ffffffffffffffff",
         "ffffffffffffffffffffffffffffff5f",
         "00",
         "01",
         "ffffffffffffffffffffffffffffff60"},
    };
    for (const auto& row : rows) {
        const Bytes modulus = unhex(row[0]), a = unhex(row[1]), b = unhex(row[2]), exponent = unhex(row[3]);
        crypto::BigModulus m;
        CHECK(m.set(modulus.data(), modulus.size()));
        crypto::BigNumber x, y, out;
        CHECK(m.read(x, a.data(), a.size()));
        CHECK(m.read(y, b.data(), b.size()));
        CHECK_EQ(text(m, x), padded(m, row[1]));
        m.add(out, x, y);
        CHECK_EQ(text(m, out), padded(m, row[4]));
        m.subtract(out, x, y);
        CHECK_EQ(text(m, out), padded(m, row[5]));
        m.multiply(out, x, y);
        CHECK_EQ(text(m, out), padded(m, row[6]));
        m.power(out, x, exponent.data(), exponent.size());
        CHECK_EQ(text(m, out), padded(m, row[7]));
        // The output can be an input.
        out = x;
        m.multiply(out, out, out);
        crypto::BigNumber square;
        m.multiply(square, x, x);
        CHECK(m.equal(out, square));
    }
}

TEST(smallModulus)
{
    for (unsigned modulus : {3u, 5u, 251u, 255u}) {
        const std::uint8_t byte = std::uint8_t(modulus);
        crypto::BigModulus m;
        CHECK(m.set(&byte, 1));
        CHECK_EQ(m.bytes(), std::size_t(1));
        for (unsigned a = 0; a < modulus; ++a) {
            for (unsigned b = 0; b < modulus; ++b) {
                const std::uint8_t ab = std::uint8_t(a), bb = std::uint8_t(b);
                crypto::BigNumber x, y, out;
                std::uint8_t result = 0;
                CHECK(m.read(x, &ab, 1) && m.read(y, &bb, 1));
                m.add(out, x, y);
                m.write(&result, out);
                CHECK_EQ(unsigned(result), (a + b) % modulus);
                m.subtract(out, x, y);
                m.write(&result, out);
                CHECK_EQ(unsigned(result), (a + modulus - b) % modulus);
                m.multiply(out, x, y);
                m.write(&result, out);
                CHECK_EQ(unsigned(result), a * b % modulus);
                CHECK_EQ(m.equal(x, y), a == b);
                CHECK_EQ(m.isZero(x), a == 0);
            }
        }
    }
}

TEST(refused)
{
    crypto::BigModulus m;
    const Bytes even = unhex("0100"), one = unhex("01"), zero = unhex("0000"), nothing;
    CHECK(!m.set(even.data(), even.size()));
    CHECK(!m.set(one.data(), one.size()));
    CHECK(!m.set(zero.data(), zero.size()));
    CHECK(!m.set(nothing.data(), 0));
    Bytes large(1025, 0xff);  // 8200 bits
    CHECK(!m.set(large.data(), large.size()));
    large[0] = 0;  // 8192 bits after a zero byte
    CHECK(m.set(large.data(), large.size()));
    CHECK_EQ(m.bits(), std::size_t(8192));

    // read refuses a number that is not less than the modulus.
    const Bytes modulus = unhex("fb"), same = unhex("00fb"), more = unhex("0100"), less = unhex("0000fa");
    CHECK(m.set(modulus.data(), modulus.size()));
    crypto::BigNumber x;
    CHECK(!m.read(x, same.data(), same.size()));
    CHECK(!m.read(x, more.data(), more.size()));
    CHECK(m.read(x, less.data(), less.size()));
}

int main()
{
    return tst::runAll("crypt_bignum");
}
