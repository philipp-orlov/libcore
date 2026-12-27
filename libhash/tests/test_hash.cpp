// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// libhash against the values Bun 1.3.0 gives (Bun.hash.*, generated once): every hash over inputs of 21 lengths that
// cross each code path, with seed 0 and seed 0xdeadbeef. Byte i of an input of length n is (i * 31 + n * 7 + 13) & 255.
#include <algorithm>
#include <cstdint>
#include <string>
#include <type_traits>
#include <vector>

#include "hash/digests.hpp"
#include "hash/hash.hpp"
#include "hash/md5.hpp"
#include "mini_test.hpp"

namespace {

struct Row
{
    std::size_t n;
    std::uint64_t seed;
    std::uint64_t v[10];  ///< in the order of the checks below
};

const Row kRows[] = {
    {0, 0u, {290873116282709081u, 46947589u, 17241709254077376921u, 3244421341483603138u, 0u, 0u, 0u, 3696677242u, 0u, 10602188539874428322u}},
    {0, 3735928559u, {17721721256746132647u, 3279079115u, 1894249175246449314u, 7383350378103974082u, 233162409u, 1552874934u, 12703781685092141186u, 3696677242u, 725724481339837487u, 9095565465875628745u}},
    {1, 0u, {17666112539459164420u, 615571411u, 5420872468942746807u, 3622887472839136718u, 12394096u, 556438029u, 15744588034618892817u, 741316371u, 15403703109595106372u, 673059305355630051u}},
    {1, 3735928559u, {15327971377844436152u, 834863512u, 1317310865570327234u, 7968261690100481358u, 4073314889u, 1883860312u, 13457231898338493560u, 741316371u, 2820366371271068597u, 7461773710257772586u}},
    {3, 0u, {2680113317454301775u, 1066607315u, 15629288735253429591u, 6488649950344268395u, 4228430367u, 3364493813u, 4312990430283302576u, 1937240723u, 8661977201915006713u, 5268136921454899801u}},
    {3, 3735928559u, {5630161339435249199u, 1770551782u, 2136940090061865429u, 1188003268518620474u, 247886357u, 3376839030u, 14171073703967086267u, 1937240723u, 7799021819993179455u, 8824316116820021870u}},
    {4, 0u, {16899846708462278628u, 3710728211u, 7519824291724914560u, 5289558372854166566u, 4216249678u, 2692306685u, 5192054888445133161u, 2993887202u, 5613859505273179580u, 7520121631009706849u}},
    {4, 3735928559u, {14588274265388225422u, 3055718276u, 4669982134395919387u, 17838108431147662517u, 3911527224u, 1601691029u, 406596061494352894u, 2993887202u, 1116851078592041886u, 7460330413011008912u}},
    {8, 0u, {5586049683012663054u, 1590414878u, 13107422640337113124u, 11317935326031723754u, 2457004518u, 2492344338u, 3645256027452596782u, 3233717942u, 15442586887028985566u, 5687278344110203454u}},
    {8, 3735928559u, {10623371322282391643u, 221800900u, 5734261565753360067u, 10428246237050287612u, 2670800234u, 1720493830u, 5032069215384344151u, 3233717942u, 9061654823776346644u, 6881044258591301879u}},
    {9, 0u, {18085195445903561393u, 2691742316u, 14640844494346195904u, 4790565195348804461u, 1662292314u, 3298559250u, 16349503744245061488u, 2523106145u, 10342926128419490345u, 9630632972183691913u}},
    {9, 3735928559u, {13769700368915591471u, 3100887678u, 14933026534820273271u, 12271508658303423678u, 2577042729u, 607322139u, 15098537107817797721u, 2523106145u, 13928741912537381845u, 1047055759503018550u}},
    {16, 0u, {10091027638046562756u, 1859325652u, 4585293781986807626u, 841884611401416764u, 101701128u, 38497430u, 2857653794983006816u, 1512357671u, 7803962459203345434u, 11805409635372591847u}},
    {16, 3735928559u, {10786904158013577724u, 3627968637u, 6489737117987131588u, 15461997692209255137u, 2644082505u, 263355979u, 11202154302413409661u, 1512357671u, 13179156170397600985u, 17423870534897418774u}},
    {17, 0u, {7101845446176618813u, 2840086014u, 16808560965630072578u, 16380122754694372925u, 2393400913u, 998160786u, 16057670924052328775u, 3168156647u, 9651429925431758998u, 920665648443985397u}},
    {17, 3735928559u, {12978861728086127386u, 2149175749u, 15786211218408507297u, 18160496495524581033u, 416100243u, 1367181852u, 14620188735212359420u, 3168156647u, 958247362998674281u, 9865938302576809785u}},
    {33, 0u, {12350555317862680202u, 265506837u, 18045698922465994960u, 5303509039674356021u, 1291348228u, 1442825685u, 6658922253351333866u, 3384411402u, 8927096733742027868u, 13013390186788946854u}},
    {33, 3735928559u, {7050856382985832681u, 1049467360u, 3147967608751155348u, 2901387305528360133u, 3553363980u, 3294572387u, 16295838095284355011u, 3384411402u, 1907175389415817684u, 8712159312499103901u}},
    {48, 0u, {8874603338636626978u, 4212530494u, 916236624331984539u, 12556490076935793761u, 2702060191u, 871288607u, 11652610189979926115u, 1000806245u, 14843937699421120994u, 5488885059484138972u}},
    {48, 3735928559u, {2022251050506398665u, 3582051982u, 6356892625135969401u, 15603302761004466107u, 1139203702u, 1856750849u, 13754838082066341799u, 1000806245u, 1412041186621599077u, 10582238070998827081u}},
    {49, 0u, {13230676448380954252u, 800829924u, 11301794737495641910u, 5611509974435063024u, 2072161648u, 2713909203u, 5511332187393281169u, 2203467091u, 948469853946669902u, 4568161708761962843u}},
    {49, 3735928559u, {1718473194634887337u, 1305010377u, 15608284711346989466u, 12203667808229792571u, 3417567064u, 3140098217u, 16519812313018468328u, 2203467091u, 9137121555700779449u, 17779377325460946993u}},
    {64, 0u, {1233002730083777839u, 1662352999u, 9233703992278104994u, 7472514556983724872u, 139599448u, 3677516790u, 12009797455083238071u, 97382230u, 7204246991656175905u, 3943809449033459064u}},
    {64, 3735928559u, {18412718787665041436u, 2469118703u, 11398869098675071144u, 14858702991321144261u, 1475429025u, 2070948782u, 7018340505353379779u, 97382230u, 10910324480710476954u, 15887049405081180830u}},
    {65, 0u, {13374351809704020644u, 558984133u, 1745131062156825272u, 12660731924255353147u, 3201471401u, 3594157802u, 3475015061910838725u, 2383434602u, 8656076483032676041u, 1563408330785446422u}},
    {65, 3735928559u, {8203296542440304716u, 2357113923u, 2085864815051965111u, 17634033719870572778u, 2028179574u, 60667470u, 10258672985088225081u, 2383434602u, 13962281478145489114u, 17390183464437347788u}},
    {127, 0u, {2986482593059409844u, 840428478u, 16817305551677544315u, 6316157490853623047u, 2249232327u, 183314216u, 5264682701169690318u, 387098558u, 18000306568640206994u, 6832377560569374548u}},
    {127, 3735928559u, {17162295336572004768u, 933801575u, 11866181304032643686u, 12526931469849357593u, 797746340u, 2531643176u, 17708378072530147009u, 387098558u, 8468914158988910968u, 15059648533540116079u}},
    {1025, 0u, {12339053544277766539u, 3877126692u, 11450384317685513428u, 13046290359462766394u, 4032052701u, 3739397894u, 13827743583538577664u, 1094728327u, 15536839773687842176u, 9572913285651543842u}},
    {1025, 3735928559u, {8228743823786307854u, 3003999629u, 784394235544511506u, 15893255958894617794u, 3906485502u, 3184761556u, 17087296623333665942u, 1094728327u, 3281205536944862959u, 5499254940817026511u}},
    {5000, 0u, {772059895864158865u, 691552822u, 14846413167645834814u, 677098730416833490u, 3977036322u, 2728802880u, 1293451969275526854u, 2072973738u, 12095104517869976323u, 17340666150456594618u}},
    {5000, 3735928559u, {17809778361007524711u, 3722006614u, 5143895318048204117u, 9473971649660793661u, 4147058604u, 734740028u, 10384911901252466535u, 2072973738u, 7945788861244737514u, 10093910630407010603u}},
};

}  // namespace

TEST(matchesBun)
{
    for (const Row& r : kRows) {
        std::vector<std::uint8_t> data(r.n);
        for (std::size_t i = 0; i < r.n; ++i)
            data[i] = std::uint8_t((i * 31 + r.n * 7 + 13) & 255);
        const void* p = data.data();
        const std::size_t n = r.n;
        const std::uint64_t seed = r.seed;
        CHECK_EQ(std::uint64_t(hash::wyhash(p, n, seed)), r.v[0]);  // wyhash
        CHECK_EQ(std::uint64_t(hash::xxhash32(p, n, std::uint32_t(seed))), r.v[1]);  // xxHash32
        CHECK_EQ(std::uint64_t(hash::xxhash64(p, n, seed)), r.v[2]);  // xxHash64
        CHECK_EQ(std::uint64_t(hash::xxh3_64(p, n, seed)), r.v[3]);  // xxHash3
        CHECK_EQ(std::uint64_t(hash::murmur3_32(p, n, std::uint32_t(seed))), r.v[4]);  // murmur32v3
        CHECK_EQ(std::uint64_t(hash::murmur2_32(p, n, std::uint32_t(seed))), r.v[5]);  // murmur32v2
        CHECK_EQ(std::uint64_t(hash::murmur64a(p, n, seed)), r.v[6]);  // murmur64v2
        CHECK_EQ(std::uint64_t(hash::cityHash32(p, n)), r.v[7]);  // cityHash32
        CHECK_EQ(std::uint64_t(hash::cityHash64WithSeed(p, n, seed)), r.v[8]);  // cityHash64
        CHECK_EQ(std::uint64_t(hash::rapidhash(p, n, seed)), r.v[9]);  // rapidhash
    }
}

namespace {

std::string md5Hex(const std::string& text, std::size_t piece)
{
    hash::Md5 m;
    for (std::size_t i = 0; i < text.size(); i += piece)
        m.update(text.data() + i, std::min(piece, text.size() - i));
    std::uint8_t out[hash::Md5::kDigestBytes];
    m.finish(out);
    std::string hex;
    for (std::uint8_t b : out) {
        hex += "0123456789abcdef"[b >> 4];
        hex += "0123456789abcdef"[b & 15];
    }
    return hex;
}

}  // namespace

// RFC 1321's test suite, then lengths around the block and padding edges fed in pieces of many sizes.
TEST(md5)
{
    CHECK(md5Hex("", 1) == "d41d8cd98f00b204e9800998ecf8427e");
    CHECK(md5Hex("a", 1) == "0cc175b9c0f1b6a831c399e269772661");
    CHECK(md5Hex("abc", 3) == "900150983cd24fb0d6963f7d28e17f72");
    CHECK(md5Hex("message digest", 64) == "f96b697d7cb7938d525a2f31aaf161d0");
    CHECK(md5Hex("abcdefghijklmnopqrstuvwxyz", 5) == "c3fcd3d76192e4007dfb496cca67e13b");
    CHECK(md5Hex("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 7) == "d174ab98d277d9f5a5611c2c9f419d9f");
    CHECK(md5Hex("12345678901234567890123456789012345678901234567890123456789012345678901234567890", 80) ==
          "57edf4a22be3c955ac49da2e2107b67a");
    for (std::size_t n : {55u, 56u, 57u, 63u, 64u, 65u, 119u, 120u, 128u, 1000u}) {
        const std::string text(n, 'x');
        const std::string whole = md5Hex(text, n);
        for (std::size_t piece : {1u, 3u, 63u, 64u, 65u, 200u})
            CHECK(md5Hex(text, piece) == whole);
    }
    CHECK(md5Hex(std::string(55, 'x'), 55) == "04364420e25c512fd958a70738aa8f72");
    CHECK(md5Hex(std::string(64, 'x'), 64) == "c1bb4f81d892b2d57947682aeb252456");
    CHECK(md5Hex(std::string(1000, 'x'), 1000) == "398533d48111e9f664b1f64cb10c4b63");
}

namespace {

/// The digest of `text` fed in pieces of `piece` bytes, as hex; `size` bytes of output (0: the digest's own size).
template <class D>
std::string digestHex(D d, const std::string& text, std::size_t piece, std::size_t size = 0)
{
    for (std::size_t i = 0; i < text.size(); i += piece)
        d.update(text.data() + i, std::min(piece, text.size() - i));
    std::vector<std::uint8_t> out(size ? size : d.digestBytes());
    if constexpr (std::is_same_v<D, hash::Keccak>)
        d.finish(out.data(), out.size());
    else
        d.finish(out.data());
    std::string hex;
    for (std::uint8_t b : out) {
        hex += "0123456789abcdef"[b >> 4];
        hex += "0123456789abcdef"[b & 15];
    }
    return hex;
}

/// 300 bytes: byte i is (i * 31 + 7) & 255.
std::string longText()
{
    std::string s(300, '\0');
    for (std::size_t i = 0; i < s.size(); ++i)
        s[i] = char((i * 31 + 7) & 255);
    return s;
}

/// The digest of "", "abc" and longText() in pieces of each size equals `want` (Python's hashlib gave the values).
template <class D>
bool matches(const D& d, const char* const (&want)[3])
{
    const std::string inputs[3] = {"", "abc", longText()};
    for (int i = 0; i < 3; ++i)
        for (std::size_t piece : {1u, 7u, 64u, 300u})
            if (digestHex(d, inputs[i], piece) != want[i])
                return false;
    return true;
}

}  // namespace

TEST(sha1)
{
    CHECK(matches(hash::Sha1(), {"da39a3ee5e6b4b0d3255bfef95601890afd80709", "a9993e364706816aba3e25717850c26c9cd0d89d",
                                 "92de59cf7739d2cf8c2598a6c55b469c29ff92b6"}));
    // Many whole blocks in one update: the SHA instructions' loop.
    CHECK(digestHex(hash::Sha1(), std::string(1000000, 'a'), 1000000) == "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
}

TEST(sha2)
{
    CHECK(matches(hash::Sha256(28), {"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f", "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
                                     "b76cf724b96117a3d64c662cf39e450f644828eba5eb0c35c98faff3"}));
    CHECK(matches(hash::Sha512(28), {"6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4", "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
                                     "2ce3c15a3c1caf7fbe8755fd9ca2bffbf0be0e004823d28f8e175817"}));
    CHECK(matches(hash::Sha512(32), {"c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
                                     "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
                                     "68432077ff51c74ba7a89da63eb55e2b1a0e70eed4fbadd3f89d3c71471da28d"}));
    CHECK(matches(hash::Sha512(48), {"38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
                                     "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
                                     "b0831e12757eb5cb023427a6f279c515890204848fd86aa7e3a2fb73aa3131b3a5d6e98fcae9cfc83e1075380a8dec69"}));
}

TEST(sha3)
{
    CHECK(matches(hash::Keccak::sha3(28), {"6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
                                           "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
                                           "7b55228125dbcb77175f48d8431022c7d3ad3906fbed7f29bc303a3b"}));
    CHECK(matches(hash::Keccak::sha3(32), {"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
                                           "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
                                           "8d57366bec794c029941c74012219bf5536d97caf6a71d0b262f203df96165a6"}));
    CHECK(matches(hash::Keccak::sha3(48), {"0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
                                           "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
                                           "530cd8b6a36238ecba21c4ea6a0b31ad094af68e19cbf0b0b50febe768753b633bcd1e716615d23e8cadbe1bc35524eb"}));
    CHECK(matches(hash::Keccak::sha3(64), {"a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f5"
                                           "00199d95b6d3e301758586281dcd26",
                                           "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e39340"
                                           "57340b4cf408d5a56592f8274eec53f0",
                                           "2a9a848b79960e78e2fdb11a4b8f1a222b094fb8fcb0a3f0732d6ce0de7056898d6dbbaaeb03731f7fd53b3dec4afd51"
                                           "b445a1e2a290b520ab78ef5628858fa0"}));
    CHECK(digestHex(hash::Keccak::shake(256), "a", 1, 8) == "867e2cb04f5a04dc");
    // 200 bytes squeezed from SHAKE128: more than one block (168 bytes) of output.
    CHECK(digestHex(hash::Keccak::shake(128), longText(), 13, 200) ==
          "4ce3d6a19515198a14cebf5618ec3ea99410d7f48c8ef70406df0248699d5a9b5ccf25182c255013c2b0669e327206681276564d44e3e0a3c792d8a"
          "b9dbc95c08733c53545f212094deca807cdb2896cefb57ff1af437f04603a0524e220beef0696ae592a7ccbbc379c3665ce6e98e9bf1a0c71d243a3c0"
          "a1d8548430dc01b1e51eef619ce9ec4807b1df89906a3873ad1644bb8b9995efac9678a4f3a9aeb52f2b48effa7d77337cac708da70dbd54e0ffd653"
          "66bceba7712206f5c050d49c88aba022fc14e29f");
}

TEST(blake2s_keyed)
{
    // The first vectors of blake2-kat.h: the key 00..1f, and the messages "" and 00.
    std::uint8_t key[32], out[32];
    for (int i = 0; i < 32; ++i)
        key[i] = std::uint8_t(i);
    auto hex = [&] {
        std::string text;
        for (std::uint8_t b : out) {
            text += "0123456789abcdef"[b >> 4];
            text += "0123456789abcdef"[b & 15];
        }
        return text;
    };
    hash::Blake2s empty(key, 32, 32);
    empty.finish(out);
    CHECK_EQ(hex(), std::string("48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49"));
    hash::Blake2s one(key, 32, 32);
    one.update(key, 1);
    one.finish(out);
    CHECK_EQ(hex(), std::string("40d15fee7c328830166ac3f918650f807e7e01e177258cdc0a39b11f598066f1"));
}

TEST(blake2_ripemd160)
{
    CHECK(matches(hash::Blake2b(64), {"786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b9"
                                      "03a685b1448b755d56f701afe9be2ce",
                                      "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9"
                                      "518d38aa8dbf1925ab92386edd4009923",
                                      "833b2333ad776e94bf1615de4612f1442fd25d89922d44fa6eab0e3c35ce83aa955d91973d4d28087ad5fe7c2d33506"
                                      "7a1d96ef6c858a5c68a79360e09f552f3"}));
    CHECK(matches(hash::Blake2s(32), {"69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
                                      "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
                                      "379394c8c8212e215b15a1228bb55514b078f88f205ffcbaea16c45ccacb81eb"}));
    CHECK(matches(hash::Ripemd160(), {"9c1185a5c5e9fc54612808977ee8f548b2258d31", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
                                      "3b02f75bfe86f2ca9c3e82e1a8a901ff49a45ff7"}));
}

int main() { return tst::runAll("hash"); }
