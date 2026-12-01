// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "base/status.hpp"
#include "mem/class_table.hpp"
#include "mini_test.hpp"

using mem::ClassTable;

static void checkTable(const ClassTable& t, std::size_t maxProbe) {
    for (std::size_t c = 0; c < t.count(); ++c) {
        CHECK_EQ(t.classOf(t.bytesOf(c)), c);
        CHECK_EQ(t.bytesOf(c) % (t.bytesOf(c) < 64 ? 16 : 64), 0u);
        if (c) {
            CHECK(t.bytesOf(c) > t.bytesOf(c - 1));
            CHECK_EQ(t.classOf(t.bytesOf(c - 1) + 1), c);   // one byte over the previous class
        }
    }
    // classOf is the smallest class that fits, for every size up to maxProbe.
    std::size_t cls = 0;
    for (std::size_t n = 1; n <= maxProbe && n <= t.maxBytes(); ++n) {
        while (t.bytesOf(cls) < n)
            ++cls;
        if (t.classOf(n) != cls) {
            CHECK_EQ(t.classOf(n), cls);
            return;
        }
    }
    CHECK_EQ(t.classOf(t.maxBytes() + 1), ClassTable::npos);
}

TEST(pow2Table) {
    const ClassTable t = ClassTable::pow2(256, std::size_t{64} << 20);
    CHECK_EQ(t.bytesOf(0), 256u);
    CHECK_EQ(t.maxBytes(), std::size_t{64} << 20);
    CHECK_EQ(t.count(), 19u);
    checkTable(t, 1u << 20);
    CHECK_EQ(t.classOf(0), 0u);
    CHECK_EQ(t.classOf(257), 1u);
}

TEST(pow2RoundsLimitsUp) {
    const ClassTable t = ClassTable::pow2(100, 1000);
    CHECK_EQ(t.bytesOf(0), 128u);
    CHECK_EQ(t.maxBytes(), 1024u);
    checkTable(t, 2000);
}

TEST(quarterStepsTable) {
    const ClassTable t = ClassTable::quarterSteps(256, 1u << 20);
    CHECK_EQ(t.bytesOf(0), 256u);
    CHECK_EQ(t.bytesOf(1), 320u);
    CHECK_EQ(t.bytesOf(2), 384u);
    CHECK_EQ(t.bytesOf(3), 448u);
    CHECK_EQ(t.bytesOf(4), 512u);
    CHECK_EQ(t.maxBytes(), 1u << 20);
    checkTable(t, 1u << 21);
}

TEST(quarterStepsStartsAtTheMinimum) {
    // Under 256 bytes the quarter of a power of two is no multiple of 64: 64, 128, 192, and 16, 32, 48 under 64.
    const ClassTable from64 = ClassTable::quarterSteps(64, 1u << 20);
    CHECK_EQ(from64.bytesOf(0), 64u);
    CHECK_EQ(from64.bytesOf(1), 128u);
    CHECK_EQ(from64.bytesOf(2), 192u);
    CHECK_EQ(from64.bytesOf(3), 256u);
    CHECK_EQ(from64.bytesOf(4), 320u);
    CHECK_EQ(from64.classOf(16), 0u);
    CHECK_EQ(from64.classOf(65), 1u);
    CHECK_EQ(from64.count(), ClassTable::quarterSteps(256, 1u << 20).count() + 3);
    checkTable(from64, 1u << 21);
    const ClassTable from16 = ClassTable::quarterSteps(1, 1024);
    const std::size_t want[] = {16, 32, 48, 64, 128, 192, 256, 320, 384, 448, 512, 640, 768, 896, 1024};
    CHECK_EQ(from16.count(), sizeof want / sizeof want[0]);
    for (std::size_t c = 0; c < from16.count(); ++c)
        CHECK_EQ(from16.bytesOf(c), want[c]);
    checkTable(from16, 2000);
    const ClassTable from100 = ClassTable::quarterSteps(100, 200);
    CHECK_EQ(from100.count(), 3u);
    CHECK_EQ(from100.bytesOf(0), 128u);
    CHECK_EQ(from100.bytesOf(1), 192u);
    CHECK_EQ(from100.maxBytes(), 256u);
}

TEST(customTable) {
    const ClassTable t = ClassTable::custom({64, 192, 1024, 4096});
    CHECK_EQ(t.count(), 4u);
    CHECK_EQ(t.classOf(65), 1u);
    CHECK_EQ(t.classOf(4096), 3u);
    CHECK_EQ(t.classOf(4097), ClassTable::npos);
    checkTable(t, 5000);
    bool threw = false;
    try { ClassTable::custom({64, 64}); } catch (const base::Error&) { threw = true; }
    CHECK(threw);
    threw = false;
    try { ClassTable::custom({100}); } catch (const base::Error&) { threw = true; }
    CHECK(threw);
    const ClassTable small = ClassTable::custom({16, 32, 48, 64, 128});
    CHECK_EQ(small.classOf(17), 1u);
    checkTable(small, 200);
    threw = false;
    try { ClassTable::custom({24}); } catch (const base::Error&) { threw = true; }
    CHECK(threw);
}

int main() { return tst::runAll("class_table"); }
