#include "radio.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <new>

#include "esp_check.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_wifi.h"
#include "freertos/message_buffer.h"
#include "freertos/semphr.h"
#include "nvs_flash.h"
#include "wire.hpp"

namespace nowseal::radio {
namespace {

constexpr std::size_t kHeaderSize = 28;  // 802.11 header, category and vendor ID
constexpr std::size_t kFcsSize = 4;
constexpr std::size_t kReceiver = 4, kSender = 10, kBroadcast = 16, kCategory = 24;
constexpr std::uint8_t kActionFrame = 0xd0;
constexpr std::array<std::uint8_t, 4> kVendorAction = {
    127,
    CONFIG_NOWSEAL_VENDOR_ID >> 16 & 0xff,
    CONFIG_NOWSEAL_VENDOR_ID >> 8 & 0xff,
    CONFIG_NOWSEAL_VENDOR_ID & 0xff,
};

// Frames are queued from the sender address on, because everything before it is already checked.
constexpr std::size_t kQueuedHeader = kHeaderSize - kSender;
// Eight of the longest frames. At 1 Mbit/s they take 100 ms, longer than any step of a handshake.
constexpr std::size_t kQueueSize = 8 * (kQueuedHeader + kMaxFrame + sizeof(std::size_t));
// A long frame to a device that is off keeps the driver busy for 30 ms.
constexpr TickType_t kSendRetries = pdMS_TO_TICKS(50);
// Application datagrams wait while this many frames are in the driver. Its queue is first in, first out, so with
// more of them every confirmation would come too late.
constexpr int kBusy = 8;
constexpr TickType_t kBusyTimeout = pdMS_TO_TICKS(100);
// Pauses of over 100 ms happen on a healthy radio. After this many in a row the count itself must be wrong.
constexpr int kMaxTimeouts = 10;

struct State {
    Mac mac;
    MessageBufferHandle_t queue = nullptr;
    TaskHandle_t task = nullptr;
    bool owns_wifi = false;
    bool owns_event_loop = false;
    bool listening = false;
    bool was_promiscuous = false;
    wifi_promiscuous_filter_t old_filter{};
    std::array<std::uint8_t, kHeaderSize + kMaxFrame> outgoing{};
    std::array<std::uint8_t, kQueuedHeader + kMaxFrame> incoming;
};
State* g_state;
// Not part of the state, because callers may still wait while nowseal stops.
std::atomic<int> g_in_driver;
std::atomic<int> g_timeouts;
std::atomic<std::uint32_t> g_overflow;
StaticSemaphore_t g_sent_memory;
const SemaphoreHandle_t g_sent = xSemaphoreCreateBinaryStatic(&g_sent_memory);

// Runs in the Wi-Fi task.
void on_frame(void* buffer, wifi_promiscuous_pkt_type_t type) {
    const auto& packet = *static_cast<const wifi_promiscuous_pkt_t*>(buffer);
    const std::uint8_t* frame = packet.payload;
    const std::size_t size = packet.rx_ctrl.sig_len;
    if (type != WIFI_PKT_MGMT || packet.rx_ctrl.rx_state != 0) return;
    if (size <= kHeaderSize + kFcsSize || size > kHeaderSize + kMaxFrame + kFcsSize) return;
    if (frame[0] != kActionFrame || std::memcmp(frame + kReceiver, g_state->mac.data(), g_state->mac.size()) != 0 ||
        std::memcmp(frame + kCategory, kVendorAction.data(), kVendorAction.size()) != 0) {
        return;
    }
    if (xMessageBufferSend(g_state->queue, frame + kSender, size - kSender - kFcsSize, 0) == 0) ++g_overflow;
    xTaskNotifyGive(g_state->task);
}

// Runs in the Wi-Fi task, also for frames that the application sends itself.
void on_sent(const esp_80211_tx_info_t* info) {
    if (std::memcmp(info->data + kCategory, kVendorAction.data(), kVendorAction.size()) != 0) return;
    const int left = --g_in_driver;
    if (left < 0) g_in_driver = 0;  // a report that came after the count was reset
    if (left < kBusy) g_timeouts = 0;
    xSemaphoreGive(g_sent);
}

esp_err_t start_wifi() {
    ESP_RETURN_ON_ERROR(nvs_flash_init(), "nowseal", "NVS cannot be used");
    const esp_err_t loop = esp_event_loop_create_default();
    if (loop != ESP_OK && loop != ESP_ERR_INVALID_STATE) return loop;
    g_state->owns_event_loop = loop == ESP_OK;

    const wifi_init_config_t config = WIFI_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_wifi_init(&config), "nowseal", "Wi-Fi does not start");
    g_state->owns_wifi = true;
    ESP_RETURN_ON_ERROR(esp_wifi_set_storage(WIFI_STORAGE_RAM), "nowseal", "Wi-Fi does not start");
    ESP_RETURN_ON_ERROR(esp_wifi_set_mode(WIFI_MODE_STA), "nowseal", "Wi-Fi does not start");
    ESP_RETURN_ON_ERROR(esp_wifi_start(), "nowseal", "Wi-Fi does not start");
    return esp_wifi_set_channel(CONFIG_NOWSEAL_WIFI_CHANNEL, WIFI_SECOND_CHAN_NONE);
}

}  // namespace

esp_err_t start() {
    g_state = new (std::nothrow) State;
    if (g_state == nullptr) return ESP_ERR_NO_MEM;

    wifi_mode_t mode;
    esp_err_t err = esp_wifi_get_mode(&mode);
    if (err == ESP_ERR_WIFI_NOT_INIT) {
        err = start_wifi();
    } else if (err == ESP_OK) {
        std::int8_t power;
        err = esp_wifi_get_max_tx_power(&power);  // fails if Wi-Fi was not started
        if (err == ESP_OK) err = nvs_flash_init();
        if (mode != WIFI_MODE_STA && mode != WIFI_MODE_APSTA) {
            ESP_LOGE("nowseal", "Wi-Fi must be in station mode, or station and access point mode");
            err = ESP_ERR_WIFI_MODE;
        }
    }
    if (err != ESP_OK) return err;

    g_state->queue = xMessageBufferCreate(kQueueSize);
    if (g_state->queue == nullptr) return ESP_ERR_NO_MEM;
    ESP_RETURN_ON_ERROR(esp_read_mac(g_state->mac.data(), ESP_MAC_WIFI_STA), "nowseal", "no MAC address");

    auto& frame = g_state->outgoing;
    frame[0] = kActionFrame;
    std::ranges::copy(g_state->mac, frame.begin() + kSender);
    std::fill_n(frame.begin() + kBroadcast, 6, 0xff);
    std::ranges::copy(kVendorAction, frame.begin() + kCategory);
    return ESP_OK;
}

esp_err_t listen(TaskHandle_t task) {
    g_state->task = task;
    g_in_driver = 0;
    g_timeouts = 0;
    g_overflow = 0;
    esp_wifi_get_promiscuous(&g_state->was_promiscuous);
    esp_wifi_get_promiscuous_filter(&g_state->old_filter);
    g_state->listening = true;

    const wifi_promiscuous_filter_t management{.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
    ESP_RETURN_ON_ERROR(esp_wifi_set_promiscuous_filter(&management), "nowseal", "cannot receive");
    ESP_RETURN_ON_ERROR(esp_wifi_set_promiscuous_rx_cb(on_frame), "nowseal", "cannot receive");
    ESP_RETURN_ON_ERROR(esp_wifi_register_80211_tx_cb(on_sent), "nowseal", "cannot send");
    return esp_wifi_set_promiscuous(true);
}

void stop() {
    if (g_state == nullptr) return;
    if (g_state->listening) {
        while (g_in_driver > 0) wait_for_sent_frame();  // or Wi-Fi takes 5 s to stop
        esp_wifi_register_80211_tx_cb(nullptr);         // first, because the next call waits for the Wi-Fi task
        esp_wifi_set_promiscuous(false);
        esp_wifi_set_promiscuous_rx_cb(nullptr);
        esp_wifi_set_promiscuous_filter(&g_state->old_filter);
        if (g_state->was_promiscuous) esp_wifi_set_promiscuous(true);
    }
    if (g_state->owns_wifi) {
        esp_wifi_stop();
        esp_wifi_deinit();
    }
    if (g_state->owns_event_loop) esp_event_loop_delete_default();
    if (g_state->queue != nullptr) vMessageBufferDelete(g_state->queue);
    delete g_state;
    g_state = nullptr;
}

Mac own_mac() { return g_state->mac; }

Received receive() {
    auto& frame = g_state->incoming;
    const std::size_t size = xMessageBufferReceive(g_state->queue, frame.data(), frame.size(), 0);
    if (size == 0) return {};
    Received received{.from = {}, .message = Bytes(frame).first(size).subspan(kQueuedHeader)};
    std::copy_n(frame.begin(), received.from.size(), received.from.begin());
    return received;
}

std::uint32_t take_overflow() { return g_overflow.exchange(0); }

void send(const Mac& to, Bytes message) {
    auto& frame = g_state->outgoing;
    if (message.size() > kMaxFrame) return;
    std::ranges::copy(to, frame.begin() + kReceiver);
    std::ranges::copy(message, frame.begin() + kHeaderSize);
    const int size = static_cast<int>(kHeaderSize + message.size());
    // The driver holds 32 frames. If it stays full, the frame counts as lost, like any other on the air.
    for (TickType_t tries = 0; tries <= kSendRetries; ++tries) {
        ++g_in_driver;
        const esp_err_t err = esp_wifi_80211_tx(WIFI_IF_STA, frame.data(), size, true);
        if (err != ESP_OK) --g_in_driver;
        if (err != ESP_ERR_NO_MEM) return;
        vTaskDelay(1);
    }
}

bool busy() { return g_in_driver >= kBusy; }

void wait_for_sent_frame() {
    if (xSemaphoreTake(g_sent, kBusyTimeout) == pdTRUE) return;
    // Reports are missing, because the application took the callback or restarted Wi-Fi.
    if (++g_timeouts >= kMaxTimeouts) g_in_driver = 0;
}

}  // namespace nowseal::radio
