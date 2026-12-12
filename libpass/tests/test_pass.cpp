// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// libpass against published values: BLAKE2b (Python's hashlib), Argon2d, Argon2i and Argon2id (RFC 9106 section 5),
// bcrypt (OpenBSD's "U*U" vector, and hashes the system's libxcrypt made). PHC strings round trip; wrong passwords
// and malformed strings are refused.
#include <stdexcept>
#include <string>
#include <utility>

#include "mini_test.hpp"
#include "pass/pass.hpp"

namespace {

std::string hex(const std::string& bytes)
{
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : bytes) {
        out += kDigits[c >> 4];
        out += kDigits[c & 15];
    }
    return out;
}

}  // namespace

TEST(blake2bVectors)
{
    CHECK_EQ(hex(pass::blake2b("abc")), std::string("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
                                                    "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"));
    CHECK_EQ(hex(pass::blake2b("", 32)), std::string("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"));
    CHECK_EQ(hex(pass::blake2b("msg", 20, std::string(16, 'k'))), std::string("b91d686dda9fb3e9aab4b1a3509cfbb1719bfad7"));
    // Across the 128-byte block edge.
    CHECK_EQ(pass::blake2b(std::string(128, 'a')).size(), std::size_t(64));
}

TEST(argon2Rfc9106)
{
    pass::Argon2Params p;
    p.memoryKiB = 32;
    p.passes = 3;
    p.lanes = 4;
    p.tagLength = 32;
    const std::string password(32, '\x01'), salt(16, '\x02'), secret(8, '\x03'), ad(12, '\x04');
    p.type = pass::Argon2Type::D;
    CHECK_EQ(hex(pass::argon2(password, salt, p, secret, ad)),
             std::string("512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"));
    p.type = pass::Argon2Type::I;
    CHECK_EQ(hex(pass::argon2(password, salt, p, secret, ad)),
             std::string("c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"));
    p.type = pass::Argon2Type::Id;
    CHECK_EQ(hex(pass::argon2(password, salt, p, secret, ad)),
             std::string("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));
}

TEST(argon2EncodedRoundTrip)
{
    pass::Argon2Params p;
    p.memoryKiB = 1024;
    p.passes = 2;
    const std::string encoded = pass::argon2Encoded("correct horse", "saltsaltsaltsalt", p);
    CHECK(encoded.rfind("$argon2id$v=19$m=1024,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$", 0) == 0);
    CHECK(pass::argon2Verify("correct horse", encoded));
    CHECK(!pass::argon2Verify("correct horsf", encoded));
    CHECK(!pass::argon2Verify("correct horse", encoded.substr(0, encoded.size() - 2)));
    CHECK(!pass::argon2Verify("x", "$argon2id$v=19$m=99999999999,t=2,p=1$c2FsdA$AAAA"));
    CHECK(!pass::argon2Verify("x", "nonsense"));
}

TEST(bcryptVectors)
{
    CHECK(pass::bcryptVerify("U*U", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"));
    CHECK(pass::bcryptVerify("password", "$2b$04$abcdefghijklmnopqrstuughE8Ev8uGFaUgY2cNEySvxngrb/Jzdm"));
    CHECK(pass::bcryptVerify(std::string(80, 'x'), "$2b$05$ABCDEFGHIJKLMNOPQRSTUuwfsLgzhX2zZ8kF927J76YsBRMf4bT26"));
    CHECK(pass::bcryptVerify(std::string(72, 'x'), "$2b$05$ABCDEFGHIJKLMNOPQRSTUuwfsLgzhX2zZ8kF927J76YsBRMf4bT26"));
    CHECK(pass::bcryptVerify("", "$2a$04$......................w74bL5gU7LSJClZClCa.Pkz14aTv/XO"));
    CHECK(!pass::bcryptVerify("U*V", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"));
    CHECK(!pass::bcryptVerify("U*U", "$2x$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"));
    const std::string made = pass::bcrypt("hunter2", 4, "0123456789abcdef");
    CHECK(made.rfind("$2b$04$", 0) == 0);
    CHECK_EQ(made.size(), std::size_t(60));
    CHECK(pass::bcryptVerify("hunter2", made));
}

TEST(bcryptPbkdfVectors)
{
    // The values of Python's bcrypt.kdf (the code of OpenBSD). The first row is the first vector of OpenBSD's test.
    // A row has the first 32 bytes and the last 16 bytes of the key.
    struct Row
    {
        std::string password, salt;
        std::size_t keyLength;
        unsigned rounds;
        const char *start, *end;
    };
    const Row rows[] = {
        {std::string("\x70\x61\x73\x73\x77\x6f\x72\x64", 8), std::string("\x73\x61\x6c\x74", 4), 32, 4,
         "5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9", "d47e579071bf427e9d8fbe842aba34d9"},
        {std::string("\x70\x61\x73\x73\x77\x6f\x72\x64", 8), std::string("\x00", 1), 16, 4,
         "c12b566235eee04c212598970a579a67", "c12b566235eee04c212598970a579a67"},
        {std::string("\x70\x61\x73\x73\x00\x77\x6f\x72", 8), std::string("\x73\x61\x00\x6c", 4), 48, 4,
         "c2d2bf0bfda09dafb3de8fb365066948efcfef9643e77252f486de188300c01f", "70c0e99501d0fc7d9194235b7274ede9"},
        {std::string("\x70\x61\x73\x73\x77\x6f\x72\x64\x00", 9), std::string("\x73\x61\x6c\x74\x00", 5), 32, 4,
         "7410e44cf4fa07bfaac8a928b1727fac001375e7bf7384370f48efd121743050", "001375e7bf7384370f48efd121743050"},
        {std::string("\x70\x61\x73\x73\x70\x68\x72\x61\x73\x65\x20\x6f\x66\x20\x61\x20\x6b\x65\x79\x20\x66\x69\x6c\x65", 24), std::string("\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f", 16), 48, 16,
         "d94cf9a7563ba5186e9b98d3eb0e046952373d905e964ea21345feb417ba5b76", "987c54072849c7faf18245574ceeb470"},
        {std::string("\x78", 1), std::string("\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f", 16), 100, 2,
         "884a90bf7c8657d1c9444f1c521d85fa70066837c31a597ea5e5f2705b0e3825", "d1a62b20acb3661a1275306e858373ac"},
        {std::string("\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67\x6c\x6f\x6e\x67", 120), std::string("\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73\x73", 40), 512, 1,
         "6724fe3c3f0291c6d25b88792b28994666a40cd6415d580c728e2f1c8d7e146a", "c7ef4868a18300c62427cf0788ec4a88"},
    };
    for (const Row& row : rows) {
        const std::string key = hex(pass::bcryptPbkdf(row.password, row.salt, row.keyLength, row.rounds));
        CHECK_EQ(key.size(), row.keyLength * 2);
        CHECK_EQ(key.substr(0, 64), std::string(row.start).substr(0, key.size()));
        CHECK_EQ(key.substr(key.size() - 32), std::string(row.end));
    }
    for (const auto& bad : {std::make_pair(std::string(), std::string("salt")), std::make_pair(std::string("password"), std::string())}) {
        bool threw = false;
        try {
            pass::bcryptPbkdf(bad.first, bad.second, 32, 4);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CHECK(threw);
    }
}

int main() { return tst::runAll("pass"); }
