// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>

namespace mem {

// Maps a request size to the size class that serves it. Built once; lookups never allocate.
class ClassTable {
public:
    static constexpr std::size_t kMaxClasses = 128;
    static constexpr std::size_t npos = ~std::size_t{0};

    // 256, 512, 1024 ... (every power of two between min and max, both rounded up to powers of two).
    static ClassTable pow2(std::size_t minBytes, std::size_t maxBytes);
    // Four classes per octave from 256 bytes: 1,1.25,1.5,1.75 x 2^k. Below that 64, 128 and 192, and under 64 bytes
    // 16, 32 and 48. From the first of these that is not below min to the first that is not below max.
    static ClassTable quarterSteps(std::size_t minBytes, std::size_t maxBytes);
    // Explicit ascending sizes (each a multiple of 64, or of 16 under 64 bytes).
    static ClassTable custom(std::initializer_list<std::size_t> sizes);
    static ClassTable custom(const std::size_t* sizes, std::size_t count);

    std::size_t count() const noexcept { return count_; }
    std::size_t bytesOf(std::size_t cls) const noexcept { return sizes_[cls]; }
    std::size_t maxBytes() const noexcept { return count_ ? sizes_[count_ - 1] : 0; }
    // Smallest class whose size is >= bytes, or npos when bytes exceeds the largest class.
    std::size_t classOf(std::size_t bytes) const noexcept {
        // (every size is a multiple of 16: the class of a small request is read from a table, a step of 16 bytes each)
        if (bytes <= kSmallBytes) {
            return std::size_t{small_[(bytes + 15) >> 4]} - 1;  // (0 for no class: npos)
        }
        return classOfLarge(bytes);
    }

private:
    static constexpr std::size_t kSmallBytes = 4096;
    std::size_t classOfLarge(std::size_t bytes) const noexcept;
    void indexSmall() noexcept;
    enum class Shape { Pow2, Quarter, Custom };
    Shape shape_ = Shape::Custom;
    std::size_t count_ = 0;
    std::size_t base_ = 0;  // Pow2/Quarter: size of class 0
    std::array<std::size_t, kMaxClasses> sizes_{};
    std::array<std::uint8_t, kSmallBytes / 16 + 1> small_{};  // the class of each small size and one; 0 above the largest
};

}  // namespace mem
