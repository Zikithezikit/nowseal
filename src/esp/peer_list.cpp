#include "peer_list.hpp"

#include <algorithm>
#include <array>

namespace nowseal {
namespace {

constexpr std::array<std::uint8_t, 4> kMagic = {'N', 'S', 'P', 'L'};
constexpr std::uint8_t kFormat = 1;
constexpr std::size_t kHeaderSize = 8;
constexpr std::size_t kChecksumSize = 4;

static_assert(sizeof(PeerEntry) == 38 && alignof(PeerEntry) == 1);  // the same layout as in flash

std::uint32_t load_le(Bytes in) {
    std::uint32_t value = 0;
    for (std::size_t i = in.size(); i-- > 0;) value = value << 8 | in[i];
    return value;
}

std::uint32_t crc32(Bytes data) {
    std::uint32_t crc = 0xffffffff;
    for (const std::uint8_t byte : data) {
        crc ^= byte;
        for (int bit = 0; bit < 8; ++bit) crc = crc >> 1 ^ (crc & 1 ? 0xedb88320 : 0);
    }
    return ~crc;
}

}  // namespace

PeerList parse_peer_list(Bytes partition, Strength identity) {
    if (partition.size() < kHeaderSize + kChecksumSize || !std::ranges::equal(partition.first(kMagic.size()), kMagic)) {
        return {.peers = {}, .problem = "no list was written yet"};
    }
    if (partition[4] != kFormat) return {.peers = {}, .problem = "unknown format"};
    const std::size_t entries = load_le(partition.subspan(6, 2)) * sizeof(PeerEntry);
    if (entries > partition.size() - kHeaderSize - kChecksumSize) return {.peers = {}, .problem = "damaged"};
    const std::size_t end = kHeaderSize + entries;
    if (crc32(partition.first(end)) != load_le(partition.subspan(end, kChecksumSize))) {
        return {.peers = {}, .problem = "damaged"};
    }
    if (partition[5] != static_cast<std::uint8_t>(identity)) {
        return {.peers = {}, .problem = "made for another identity strength"};
    }
    const auto* first = reinterpret_cast<const PeerEntry*>(partition.data() + kHeaderSize);
    return {.peers = {first, entries / sizeof(PeerEntry)}};
}

}  // namespace nowseal
