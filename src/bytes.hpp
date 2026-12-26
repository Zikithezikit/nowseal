#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace nowseal {

// Byte by byte, because casting a packet pointer to uint64_t* breaks alignment and aliasing rules.
constexpr void store_le64(std::span<std::uint8_t, 8> out, std::uint64_t value) {
    for (std::size_t i = 0; i < 8; ++i) {
        out[i] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

constexpr std::uint64_t load_le64(std::span<const std::uint8_t, 8> in) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(in[i]) << (8 * i);
    }
    return value;
}

constexpr void store_le32(std::span<std::uint8_t, 4> out, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i) {
        out[i] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

constexpr std::uint32_t load_le32(std::span<const std::uint8_t, 4> in) {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(in[i]) << (8 * i);
    }
    return value;
}

}  // namespace nowseal
