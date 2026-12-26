// Reads the peer list that tools/provision.py writes to flash. No ESP-IDF code, so it can be tested on a PC.
#pragma once

#include <span>

#include "node.hpp"

namespace nowseal {

struct PeerList {
    std::span<const PeerEntry> peers;  // points into the parsed bytes
    const char* problem = nullptr;     // why the list cannot be used
};

PeerList parse_peer_list(Bytes partition, Strength identity);

}  // namespace nowseal
