#include "storage.hpp"

#include <algorithm>

#include "esp_random.h"
#include "nvs.h"

namespace nowseal {
namespace {

constexpr char kNamespace[] = "nowseal";
constexpr char kSecretsKey[] = "secrets";

// One blob for both, so that a power cut cannot save only one of them.
using Stored = std::array<std::uint8_t, sizeof(Secrets::seed) + sizeof(Secrets::coin)>;

esp_err_t make_and_save(nvs_handle_t nvs, Stored& stored) {
    std::array<std::uint8_t, 48> entropy;
    esp_fill_random(entropy.data(), entropy.size());
    const Secrets fresh = make_secrets(entropy);
    std::ranges::copy(fresh.coin, std::ranges::copy(fresh.seed, stored.begin()).out);
    wipe(entropy);

    const esp_err_t err = nvs_set_blob(nvs, kSecretsKey, stored.data(), stored.size());
    return err == ESP_OK ? nvs_commit(nvs) : err;
}

}  // namespace

esp_err_t load_secrets(Secrets& secrets) {
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(kNamespace, NVS_READWRITE, &nvs);
    if (err != ESP_OK) return err;

    Stored stored{};
    std::size_t size = stored.size();
    err = nvs_get_blob(nvs, kSecretsKey, stored.data(), &size);
    // Any other error may be temporary, and new secrets would make every peer list wrong.
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = make_and_save(nvs, stored);
    } else if (err == ESP_OK && size != stored.size()) {
        err = ESP_ERR_NVS_INVALID_LENGTH;
    }
    nvs_close(nvs);

    if (err == ESP_OK) {
        std::copy_n(stored.begin(), secrets.seed.size(), secrets.seed.begin());
        std::copy_n(stored.begin() + secrets.seed.size(), secrets.coin.size(), secrets.coin.begin());
    }
    wipe(stored);
    return err;
}

PeerPartition::PeerPartition(Strength identity) {
    const esp_partition_t* partition =
        esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "nowseal");
    if (partition == nullptr) {
        list_.problem = "the partition table has no \"nowseal\" partition";
        return;
    }
    const void* data = nullptr;
    if (esp_partition_mmap(partition, 0, partition->size, ESP_PARTITION_MMAP_DATA, &data, &map_) != ESP_OK) {
        list_.problem = "the partition cannot be read";
        return;
    }
    list_ = parse_peer_list({static_cast<const std::uint8_t*>(data), partition->size}, identity);
}

PeerPartition::~PeerPartition() {
    if (map_ != 0) esp_partition_munmap(map_);
}

}  // namespace nowseal
