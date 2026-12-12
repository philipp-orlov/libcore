// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The timing test of X25519 and of Ed25519 signing, with the method of dudect (Reparaz, Balasch, Verbauwhede:
// "Dude, is my code constant time?"). It times each operation with a fixed secret and with random secrets, in a random
// order, and compares the two sets of times with Welch's t-test. A |t| above 10 shows a time that depends on the
// secret. A small |t| shows no leak on this processor; it does not prove that there is none.
//
// Usage: crypt_timing [measurements for each operation, default 200000]. Exit code 1 when a |t| is above 10.
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "crypt/ed25519.hpp"
#include "crypt/random.hpp"
#include "crypt/x25519.hpp"

namespace {

struct Sample
{
    double time;
    bool random;
};

double welch(const std::vector<Sample>& samples, double limit)
{
    double n[2] = {0, 0}, mean[2] = {0, 0}, m2[2] = {0, 0};
    for (const Sample& s : samples) {
        if (s.time > limit)
            continue;
        const int c = s.random;
        n[c] += 1;
        const double delta = s.time - mean[c];
        mean[c] += delta / n[c];
        m2[c] += delta * (s.time - mean[c]);
    }
    const double v0 = m2[0] / (n[0] - 1), v1 = m2[1] / (n[1] - 1);
    return (mean[0] - mean[1]) / std::sqrt(v0 / n[0] + v1 / n[1]);
}

/// `run(random)` does one operation with the fixed or a random secret and returns nothing; it is timed whole.
template <class Prepare, class Run>
bool measure(const char* name, std::size_t count, Prepare prepare, Run run)
{
    std::vector<Sample> samples(count);
    std::vector<double> sorted(count);
    for (std::size_t i = 0; i < count; ++i) {
        std::uint8_t coin;
        crypto::randomBytes(&coin, 1);
        const bool random = coin & 1;
        prepare(random);
        const auto start = std::chrono::steady_clock::now();
        run();
        const auto end = std::chrono::steady_clock::now();
        samples[i] = {std::chrono::duration<double, std::nano>(end - start).count(), random};
        sorted[i] = samples[i].time;
    }
    std::sort(sorted.begin(), sorted.end());
    // The slow measurements are interrupts and other programs. Compare all, then only the fastest 90% and 50%.
    double worst = 0;
    std::printf("%-14s median %.0f ns;", name, sorted[count / 2]);
    for (const double part : {1.0, 0.9, 0.5}) {
        const double t = welch(samples, sorted[std::size_t(double(count - 1) * part)]);
        std::printf(" t(%.0f%%) = %+.2f", part * 100, t);
        worst = std::max(worst, std::fabs(t));
    }
    std::printf("  %s\n", worst > 10 ? "LEAK" : "ok");
    return worst <= 10;
}

}  // namespace

int main(int argc, char** argv)
{
    const std::size_t count = argc > 1 ? std::size_t(std::strtoull(argv[1], nullptr, 10)) : 200000;
    bool ok = true;

    {
        std::uint8_t fixedKey[32], key[32], peer[32], out[32];
        std::memset(fixedKey, 0, sizeof fixedKey);  // the lowest number of set bits after the clamp
        crypto::randomBytes(peer, sizeof peer);
        ok &= measure(
            "x25519", count,
            [&](bool random) {
                // The same work before each measurement of the two sets: only the secret differs.
                std::uint8_t randomKey[32];
                crypto::randomBytes(randomKey, sizeof randomKey);
                std::memcpy(key, random ? randomKey : fixedKey, sizeof key);
            },
            [&] { crypto::x25519(out, key, peer); });
    }
    {
        std::uint8_t seed[32], message[64], signature[64];
        std::memset(seed, 0, sizeof seed);
        crypto::randomBytes(message, sizeof message);
        const crypto::Ed25519Key fixedKey(seed);
        crypto::Ed25519Key key = fixedKey;
        ok &= measure(
            "ed25519 sign", count,
            [&](bool random) {
                crypto::randomBytes(seed, sizeof seed);
                const crypto::Ed25519Key randomKey(seed);
                key = random ? randomKey : fixedKey;
            },
            [&] { key.sign(signature, message, sizeof message); });
    }
    return ok ? 0 : 1;
}
