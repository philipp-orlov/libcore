// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// zip::Stream and the one-shot forms: round trips in each format, streaming in pieces, several gzip members, a
// cap that stops a bomb, corrupt input, CRC-32.
#include <algorithm>
#include <cstdlib>
#include <random>
#include <string>
#include <vector>

#include "mini_test.hpp"
#include "zip/zip.hpp"

TEST(roundTripsInEachFormat)
{
    std::string text;
    for (int i = 0; i < 20000; ++i)
        text += "line " + std::to_string(i % 97) + "\n";
    std::mt19937 rng(7);
    std::string random(100000, '\0');
    for (char& c : random)
        c = char(rng());
    for (const std::string* data : {&text, &random}) {
        for (zip::Format f : {zip::Format::Zlib, zip::Format::Gzip, zip::Format::Raw}) {
            std::string z, back;
            CHECK(zip::deflate(f, *data, z) == zip::Status::Ok);
            CHECK(zip::inflate(f, z, back) == zip::Status::Ok);
            CHECK(back == *data);
            if (f != zip::Format::Raw) {
                back.clear();
                CHECK(zip::inflate(zip::Format::Auto, z, back) == zip::Status::Ok);
                CHECK(back == *data);
            }
        }
    }
    std::string z, back;
    CHECK(zip::deflate(zip::Format::Gzip, "", z) == zip::Status::Ok);
    CHECK(zip::inflate(zip::Format::Gzip, z, back) == zip::Status::Ok);
    CHECK(back.empty());
}

TEST(streamingInPiecesAndSeveralMembers)
{
    std::string text(300000, 'a');
    for (std::size_t i = 0; i < text.size(); i += 7)
        text[i] = char('a' + i % 26);
    auto d = zip::Stream::deflater(zip::Format::Gzip);
    std::string z;
    for (std::size_t i = 0; i < text.size(); i += 1000)
        CHECK(d->write(text.data() + i, 1000, zip::Flush::None, z) == zip::Status::Ok);
    CHECK(d->write(nullptr, 0, zip::Flush::Finish, z) == zip::Status::End);
    auto inf = zip::Stream::inflater(zip::Format::Gzip);
    std::string back;
    zip::Status st = zip::Status::Ok;
    for (std::size_t i = 0; i < z.size() && st == zip::Status::Ok; i += 333)
        st = inf->write(z.data() + i, std::min<std::size_t>(333, z.size() - i), zip::Flush::None, back);
    CHECK(st == zip::Status::End);
    CHECK(back == text);
    std::string a, b, joined;
    zip::deflate(zip::Format::Gzip, "first ", a);
    zip::deflate(zip::Format::Gzip, "second", b);
    CHECK(zip::inflate(zip::Format::Gzip, a + b, joined) == zip::Status::Ok);
    CHECK_EQ(joined, std::string("first second"));
}

TEST(capAndCorruptInput)
{
    std::string bomb, out;
    zip::deflate(zip::Format::Gzip, std::string(10 << 20, '\0'), bomb);
    zip::Options o;
    o.maxOutput = 1 << 20;
    CHECK(zip::inflate(zip::Format::Gzip, bomb, out, o) == zip::Status::TooLarge);
    CHECK(out.size() <= (std::size_t(1) << 20) + 65536);
    out.clear();
    const char* message = nullptr;
    CHECK(zip::inflate(zip::Format::Zlib, "not zlib data", out, {}, &message) == zip::Status::Error);
    CHECK(message && *message);
    std::string z;
    zip::deflate(zip::Format::Zlib, "truncated stream here", z);
    out.clear();
    CHECK(zip::inflate(zip::Format::Zlib, z.substr(0, z.size() - 3), out) == zip::Status::Error);
    CHECK_EQ(zip::crc32("hello"), std::uint32_t(0x3610a686));
    CHECK_EQ(zip::crc32("lo", zip::crc32("hel")), std::uint32_t(0x3610a686));
}

TEST(zstdRoundTripsAndFrames)
{
    if (!zip::zstdAvailable())
        return;
    std::string text;
    for (int i = 0; i < 30000; ++i)
        text += "zstd line " + std::to_string(i % 101) + "\n";
    std::string z, back;
    CHECK(zip::deflate(zip::Format::Zstd, text, z) == zip::Status::Ok);
    CHECK(z.size() < text.size() / 10);
    CHECK(zip::inflate(zip::Format::Zstd, z, back) == zip::Status::Ok);
    CHECK(back == text);
    // Streaming in pieces, two frames one after the other, a cap, a truncated frame.
    auto d = zip::Stream::deflater(zip::Format::Zstd);
    std::string streamed;
    for (std::size_t i = 0; i < text.size(); i += 4096)
        CHECK(d->write(text.data() + i, std::min<std::size_t>(4096, text.size() - i), zip::Flush::None, streamed) == zip::Status::Ok);
    CHECK(d->write(nullptr, 0, zip::Flush::Finish, streamed) == zip::Status::End);
    // Fed in pieces, then a Finish with nothing more (as fetch does at the end of a body).
    auto in = zip::Stream::inflater(zip::Format::Zstd);
    std::string pieces;
    for (std::size_t i = 0; i < z.size(); i += 100)
        CHECK(in->write(z.data() + i, std::min<std::size_t>(100, z.size() - i), zip::Flush::None, pieces) == zip::Status::Ok);
    CHECK(in->write(nullptr, 0, zip::Flush::Finish, pieces) == zip::Status::End);
    CHECK(pieces == text);
    std::string two;
    CHECK(zip::inflate(zip::Format::Zstd, streamed + z, two) == zip::Status::Ok);
    CHECK(two == text + text);
    zip::Options o;
    o.maxOutput = 1000;
    std::string capped;
    CHECK(zip::inflate(zip::Format::Zstd, z, capped, o) == zip::Status::TooLarge);
    std::string cut;
    CHECK(zip::inflate(zip::Format::Zstd, z.substr(0, z.size() / 2), cut) == zip::Status::Error);
}

TEST(oneShotAndStreamsAgree)
{
    // The one-shot forms may use libdeflate, the streams zlib: each reads what the other writes.
    std::string text;
    for (int i = 0; i < 50000; ++i)
        text += "agree " + std::to_string(i % 89) + "\n";
    for (zip::Format f : {zip::Format::Zlib, zip::Format::Gzip, zip::Format::Raw}) {
        std::string z, back;
        CHECK(zip::deflate(f, text, z) == zip::Status::Ok);
        auto in = zip::Stream::inflater(f);
        CHECK(in->write(z.data(), z.size(), zip::Flush::Finish, back) == zip::Status::End);
        CHECK(back == text);
        auto d = zip::Stream::deflater(f);
        std::string streamed, again;
        CHECK(d->write(text.data(), text.size(), zip::Flush::Finish, streamed) == zip::Status::End);
        CHECK(zip::inflate(f, streamed, again) == zip::Status::Ok);
        CHECK(again == text);
    }
}

TEST(largeDataOfEveryKindRoundTrips)
{
    // Repeats and data that does not compress go another way than other data, and what changes on the way goes both.
    std::mt19937 rng(11);
    const auto noise = [&](std::size_t n) {
        std::string s(n, '\0');
        for (char& c : s)
            c = char(rng());
        return s;
    };
    const auto words = [&](std::size_t n) {
        std::string s;
        while (s.size() < n)
            s += "word" + std::to_string(rng() % 5000) + (rng() % 9 ? " " : "\n");
        s.resize(n);
        return s;
    };
    const auto repeat = [&](std::size_t period, std::size_t n) {
        std::string s = noise(period);
        while (s.size() < n)
            s += s.substr(0, std::min(s.size(), n - s.size()));
        return s;
    };
    std::vector<std::string> all = {std::string(1 << 20, '\0'), noise(400000), words(400000)};
    for (std::size_t period : {1, 2, 3, 7, 8, 45, 258, 4000, 32767, 32768, 32769, 70000})
        all.push_back(repeat(period, 300000 + period));
    for (std::size_t tail : {0, 1, 2, 3, 15, 16, 17, 259, 260, 261})
        all.push_back(std::string(262144 + tail, 'x') + words(tail));
    all.push_back(std::string(300000, 'a') + words(300000));
    all.push_back(noise(300000) + words(5000) + std::string(300000, 'b') + noise(100));
    all.push_back(words(5000) + std::string(600000, 'c'));
    all.push_back(words(1100000));  // several parts, and several blocks in each
    all.push_back(words(300000) + noise(300000) + std::string(300000, 'd') + words(524288));
    for (int k = 0; k < 40; ++k) {
        std::string s;
        while (s.size() < 262144)
            switch (rng() % 3) {
                case 0: s += repeat(1 + rng() % 300, 1 + rng() % 60000); break;
                case 1: s += noise(rng() % 20000); break;
                default: s += words(rng() % (k % 2 ? 300 : 30000)); break;
            }
        all.push_back(s);
    }
    for (const std::string& data : all)
        for (zip::Format f : {zip::Format::Zlib, zip::Format::Gzip, zip::Format::Raw})
            for (int run : {1, 5, 6, 9, -1, -6, -9}) {  // the level; negative: in parts, on threads
                zip::Options o;
                o.level = std::abs(run);
                o.threads = run < 0 ? 4 : 0;
                std::string z = "before", back;
                CHECK(zip::deflate(f, data, z, o) == zip::Status::Ok);
                CHECK(z.compare(0, 6, "before") == 0);
                z.erase(0, 6);
                if (run < 0) {
                    std::string alone;
                    o.threads = 1;
                    CHECK(zip::deflate(f, data, alone, o) == zip::Status::Ok);
                    CHECK(alone == z);  // the number of threads changes nothing
                }
                CHECK(z.size() < data.size() + data.size() / 1000 + 100);
                CHECK(zip::inflate(f, z, back) == zip::Status::Ok);
                CHECK(back == data);
                // (zlib reads it too, and finds the checksum and the headers right.)
                std::string streamed;
                auto in = zip::Stream::inflater(f);
                CHECK(in->write(z.data(), z.size(), zip::Flush::Finish, streamed) == zip::Status::End);
                CHECK(streamed == data);
            }
}

TEST(smallDataOfEverySizeRoundTrips)
{
    std::mt19937 rng(23);
    std::vector<std::string> kinds(6);
    std::string& words = kinds[0];
    while (words.size() < 70000)
        words += "word" + std::to_string(rng() % 500) + (rng() % 9 ? " " : "\n");
    for (int i = 0; i < 70000; ++i) {
        kinds[1] += char(rng());                         // nothing repeats
        kinds[2] += 'x';                                 // one long match
        kinds[3] += char(i);                             // every byte as often as the others
        kinds[4] += "abc"[rng() % 3];                    // short matches everywhere
        char halved = 'a';  // counts that halve: the longest codes
        while (halved < 'y' && rng() % 2)
            ++halved;
        kinds[5] += halved;
    }
    std::vector<std::size_t> sizes = {32767, 32768, 32769, 32780, 65532, 65535, 65536, 65537};
    for (std::size_t n = 0; n <= 600; ++n)
        sizes.push_back(n);
    for (int i = 0; i < 100; ++i)
        sizes.push_back(rng() % 65536);
    std::string mixed;  // what it holds changes all the time: several blocks, some of them stored
    for (std::size_t i = 0; mixed.size() < 70000; ++i)
        mixed += kinds[i % 3].substr(rng() % 50000, 5000 + rng() % 4000);
    kinds.push_back(mixed);
    for (const std::string& kind : kinds)
        for (const std::size_t n : sizes)
            for (zip::Format f : {zip::Format::Zlib, zip::Format::Gzip, zip::Format::Raw}) {
                const std::string data = kind.substr(rng() % 1000, n);
                std::string z, back, streamed;
                CHECK(zip::deflate(f, data, z) == zip::Status::Ok);
                CHECK(z.size() <= data.size() + 24 + data.size() / 5000 * 5);  // (blocks that grow are stored)
                CHECK(zip::inflate(f, z, back) == zip::Status::Ok);
                CHECK(back == data);
                auto in = zip::Stream::inflater(f);  // (zlib)
                CHECK(in->write(z.data(), z.size(), zip::Flush::Finish, streamed) == zip::Status::End);
                CHECK(streamed == data);
            }
}

TEST(brotliRoundTripsAndStreams)
{
    if (!zip::brotliAvailable())
        return;
    std::string text;
    for (int i = 0; i < 30000; ++i)
        text += "brotli line " + std::to_string(i % 103) + "\n";
    std::string z, back;
    zip::Options fast;
    fast.level = 4;
    CHECK(zip::deflate(zip::Format::Brotli, text, z, fast) == zip::Status::Ok);
    CHECK(z.size() < text.size() / 10);
    CHECK(zip::inflate(zip::Format::Brotli, z, back) == zip::Status::Ok);
    CHECK(back == text);
    auto d = zip::Stream::deflater(zip::Format::Brotli, fast);
    std::string streamed;
    for (std::size_t i = 0; i < text.size(); i += 4096) {
        const zip::Flush f = i % 40960 == 0 ? zip::Flush::Sync : zip::Flush::None;
        CHECK(d->write(text.data() + i, std::min<std::size_t>(4096, text.size() - i), f, streamed) == zip::Status::Ok);
    }
    CHECK(d->write(nullptr, 0, zip::Flush::Finish, streamed) == zip::Status::End);
    auto in = zip::Stream::inflater(zip::Format::Brotli);
    std::string pieces;
    for (std::size_t i = 0; i + 100 < streamed.size(); i += 100)
        CHECK(in->write(streamed.data() + i, 100, zip::Flush::None, pieces) == zip::Status::Ok);
    const std::size_t last = (streamed.size() - 1) / 100 * 100;
    CHECK(in->write(streamed.data() + last, streamed.size() - last, zip::Flush::Finish, pieces) == zip::Status::End);
    CHECK(pieces == text);
    zip::Options o;
    o.maxOutput = 1000;
    std::string capped, cut, bad;
    CHECK(zip::inflate(zip::Format::Brotli, z, capped, o) == zip::Status::TooLarge);
    CHECK(zip::inflate(zip::Format::Brotli, z.substr(0, z.size() / 2), cut) == zip::Status::Error);
    const char* message = nullptr;
    CHECK(zip::inflate(zip::Format::Brotli, "\xff\xff\xff not brotli", bad, {}, &message) == zip::Status::Error);
    CHECK(message && *message);
    // A parameter by number: BROTLI_PARAM_LGWIN 10.
    zip::Options small;
    small.level = 5;
    small.params = {{2, 10}};
    std::string zs, backs;
    CHECK(zip::deflate(zip::Format::Brotli, text, zs, small) == zip::Status::Ok);
    CHECK(zip::inflate(zip::Format::Brotli, zs, backs) == zip::Status::Ok);
    CHECK(backs == text);
}

int main() { return tst::runAll("zip"); }
