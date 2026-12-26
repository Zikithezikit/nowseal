// What nowseal keeps in flash: the two long-term secrets in NVS and the peer list in its own partition.
#pragma once

#include "esp_err.h"
#include "esp_partition.h"
#include "peer_list.hpp"

namespace nowseal {

// Makes the secrets on first start. The radio must be on, because the hardware random numbers depend on it.
esp_err_t load_secrets(Secrets& secrets);

// Maps the "nowseal" partition while it is in scope.
class PeerPartition {
public:
    explicit PeerPartition(Strength identity);
    ~PeerPartition();
    PeerPartition(const PeerPartition&) = delete;
    PeerPartition& operator=(const PeerPartition&) = delete;

    const PeerList& list() const { return list_; }

private:
    PeerList list_;
    esp_partition_mmap_handle_t map_ = 0;
};

}  // namespace nowseal
