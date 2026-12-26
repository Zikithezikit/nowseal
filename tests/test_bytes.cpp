#undef NDEBUG
#include <array>
#include <cassert>
#include <cstdint>

#include "bytes.hpp"

int main() {
    std::array<std::uint8_t, 8> buf{};
    nowseal::store_le64(buf, 0x0102030405060708);
    assert((buf == std::array<std::uint8_t, 8>{8, 7, 6, 5, 4, 3, 2, 1}));

    for (std::uint64_t v : {std::uint64_t{0}, std::uint64_t{0xff}, std::uint64_t{1} << 63, ~std::uint64_t{0}}) {
        nowseal::store_le64(buf, v);
        assert(nowseal::load_le64(buf) == v);
    }

    std::array<std::uint8_t, 4> word{};
    nowseal::store_le32(word, 0x81020304);
    assert((word == std::array<std::uint8_t, 4>{4, 3, 2, 0x81}));
    assert(nowseal::load_le32(word) == 0x81020304);
}
