#undef NDEBUG
#include <cassert>
#include <cstring>
#include <memory>
#include <vector>

#include "esp/peer_list.hpp"

using namespace nowseal;

namespace {

// Two entries for ML-KEM-768, as tools/provision.py writes them, with 0xff after them as in erased flash.
std::vector<std::uint8_t> sample() {
    std::vector<std::uint8_t> flash = {'N', 'S', 'P', 'L', 1, 2, 2, 0};
    for (int i = 0; i < 76; ++i) flash.push_back(static_cast<std::uint8_t>(i));
    for (const int byte : {0x13, 0x8d, 0x1e, 0x62}) flash.push_back(static_cast<std::uint8_t>(byte));
    flash.resize(200, 0xff);
    return flash;
}

bool rejected(Bytes flash, Strength identity = Strength::k768) {
    const PeerList list = parse_peer_list(flash, identity);
    return list.problem != nullptr && list.peers.empty();
}

}  // namespace

int main() {
    const auto flash = sample();
    const PeerList list = parse_peer_list(flash, Strength::k768);
    assert(list.problem == nullptr && list.peers.size() == 2);
    assert(list.peers[0].mac[0] == 0 && list.peers[0].hash[0] == 6 && list.peers[1].mac[0] == 38);

    assert(rejected(flash, Strength::k512));
    assert(rejected(std::vector<std::uint8_t>(200, 0xff)));
    for (std::size_t i = 0; i < 88; ++i) {
        auto damaged = flash;
        damaged[i] ^= 1;
        assert(rejected(damaged));
        const std::unique_ptr<std::uint8_t[]> cut(new std::uint8_t[i]);  // exact size, so reading past it is caught
        std::memcpy(cut.get(), flash.data(), i);
        assert(rejected({cut.get(), i}));
    }
    auto too_many = flash;
    too_many[6] = too_many[7] = 0xff;
    assert(rejected(too_many));
}
