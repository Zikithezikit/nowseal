// The C API, and the one task that owns the protocol state.
#include "nowseal.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cinttypes>
#include <cstdio>
#include <memory>
#include <mutex>
#include <new>

#include "esp_check.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "node.hpp"
#include "radio.hpp"
#include "storage.hpp"

namespace nowseal {
namespace {

constexpr char kTag[] = "nowseal";

#if CONFIG_NOWSEAL_IDENTITY_512
constexpr Strength kIdentity = Strength::k512;
#elif CONFIG_NOWSEAL_IDENTITY_1024
constexpr Strength kIdentity = Strength::k1024;
#else
constexpr Strength kIdentity = Strength::k768;
#endif

#if CONFIG_NOWSEAL_SESSION_512
constexpr Strength kSession = Strength::k512;
#elif CONFIG_NOWSEAL_SESSION_1024
constexpr Strength kSession = Strength::k1024;
#else
constexpr Strength kSession = Strength::k768;
#endif

constexpr std::uint8_t kAcceptedSessions = 0
#if CONFIG_NOWSEAL_ACCEPT_512
                                           | 1 << static_cast<int>(Strength::k512)
#endif
#if CONFIG_NOWSEAL_ACCEPT_768
                                           | 1 << static_cast<int>(Strength::k768)
#endif
#if CONFIG_NOWSEAL_ACCEPT_1024
                                           | 1 << static_cast<int>(Strength::k1024)
#endif
    ;

// Measured peaks on an ESP32-S3, the largest of -Og, -Os and -O2: 6.8 KB with ML-KEM on the heap, and 17.4, 24.1 and
// 30.5 KB on the stack for 512, 768 and 1024. The rest is for the callbacks of the application.
#if CONFIG_NOWSEAL_MLKEM_HEAP
constexpr std::uint32_t kStackSize = 11 * 1024;
#elif CONFIG_NOWSEAL_MLKEM_1024
constexpr std::uint32_t kStackSize = 35 * 1024;
#elif CONFIG_NOWSEAL_MLKEM_768
constexpr std::uint32_t kStackSize = 28 * 1024;
#else
constexpr std::uint32_t kStackSize = 22 * 1024;
#endif
constexpr UBaseType_t kPriority = 5;
// Reliable messages alone can keep the radio busy, and a datagram must get its turn.
constexpr std::uint32_t kRadioWait = 100;

std::atomic<nowseal_recv_cb_t> g_recv_cb;
std::atomic<nowseal_event_cb_t> g_event_cb;
std::atomic<TaskHandle_t> g_task;

bool in_task() { return xTaskGetCurrentTaskHandle() == g_task; }

std::uint64_t now_ms() { return static_cast<std::uint64_t>(esp_timer_get_time()) / 1000; }

class EspHost final : public Host {
public:
    void transmit(const Mac& to, Bytes message) override { radio::send(to, message); }
    void entropy(MutBytes out) override { esp_fill_random(out.data(), out.size()); }
    void on_message(const Mac& from, Bytes data) override {
        if (const auto cb = g_recv_cb.load()) cb(from.data(), data.data(), data.size());
    }
    void on_event(const Mac& peer, Event event) override {
        if (const auto cb = g_event_cb.load()) cb(peer.data(), static_cast<nowseal_event_t>(event));
    }
    void on_drop(const Mac& from, Drop reason) override {
        if (count_drops(reason, 1)) {
            ESP_LOGD(kTag, "dropped from " MACSTR ": %s, %" PRIu32 " so far", MAC2STR(from), name(reason),
                     drops_[index(reason)].count);
        }
    }
    void on_overflow(std::uint32_t frames) {
        if (count_drops(Drop::overflow, frames)) {
            ESP_LOGD(kTag, "dropped: %s, %" PRIu32 " so far", name(Drop::overflow),
                     drops_[index(Drop::overflow)].count);
        }
    }
    void copy_drops(std::uint32_t* counts) const {
        for (const DropCount& drop : drops_) *counts++ = drop.count;
    }

private:
    struct DropCount {
        std::uint32_t count = 0;
        std::uint64_t next_log = 0;
    };

    static std::size_t index(Drop reason) { return static_cast<std::size_t>(reason); }
    static const char* name(Drop reason) {
        static constexpr std::array<const char*, NOWSEAL_DROP_REASONS> kNames = {"malformed",
                                                                                 "sender not on the peer list",
                                                                                 "key does not match the peer list",
                                                                                 "strength not accepted",
                                                                                 "bad cookie",
                                                                                 "bad tag",
                                                                                 "repeated",
                                                                                 "unexpected",
                                                                                 "too early",
                                                                                 "busy",
                                                                                 "no memory",
                                                                                 "receive queue full"};
        return kNames[index(reason)];
    }
    // True once a second for each reason, so that nobody can flood the log.
    bool count_drops(Drop reason, std::uint32_t frames) {
        DropCount& drop = drops_[index(reason)];
        drop.count += frames;
        const std::uint64_t now = now_ms();
        if (now < drop.next_log) return false;
        drop.next_log = now + 1000;
        return true;
    }

    std::array<DropCount, NOWSEAL_DROP_REASONS> drops_;
};
static_assert(static_cast<int>(Drop::malformed) == NOWSEAL_DROP_MALFORMED &&
              static_cast<int>(Drop::unknown_sender) == NOWSEAL_DROP_UNKNOWN_SENDER &&
              static_cast<int>(Drop::wrong_key) == NOWSEAL_DROP_WRONG_KEY &&
              static_cast<int>(Drop::wrong_suite) == NOWSEAL_DROP_WRONG_SUITE &&
              static_cast<int>(Drop::bad_cookie) == NOWSEAL_DROP_BAD_COOKIE &&
              static_cast<int>(Drop::bad_tag) == NOWSEAL_DROP_BAD_TAG &&
              static_cast<int>(Drop::repeated) == NOWSEAL_DROP_REPEATED &&
              static_cast<int>(Drop::unexpected) == NOWSEAL_DROP_UNEXPECTED &&
              static_cast<int>(Drop::early) == NOWSEAL_DROP_EARLY &&
              static_cast<int>(Drop::busy) == NOWSEAL_DROP_BUSY &&
              static_cast<int>(Drop::no_memory) == NOWSEAL_DROP_NO_MEMORY &&
              static_cast<int>(Drop::overflow) == NOWSEAL_DROP_OVERFLOW);
static_assert(static_cast<int>(Event::connected) == NOWSEAL_CONNECTED &&
              static_cast<int>(Event::connect_failed) == NOWSEAL_CONNECT_FAILED &&
              static_cast<int>(Event::disconnected) == NOWSEAL_DISCONNECTED &&
              static_cast<int>(Event::closed) == NOWSEAL_CLOSED &&
              static_cast<int>(Event::keys_swapped) == NOWSEAL_KEYS_SWAPPED &&
              static_cast<int>(Event::swap_failed) == NOWSEAL_SWAP_FAILED);

void log_identity(const Hash& hash) {
    char hex[2 * sizeof(Hash) + 1];
    for (std::size_t i = 0; i < hash.size(); ++i) std::snprintf(hex + 2 * i, 3, "%02x", hash[i]);
    // tools/provision.py reads this line.
    ESP_LOGI(kTag, "device " MACSTR " ml-kem-%d %s", MAC2STR(radio::own_mac()), 256 * (static_cast<int>(kIdentity) + 1),
             hex);
}

class Service {
public:
    ~Service() {
        if (node_ != nullptr) {
            auto stop = [this] { stopped_ = true; };
            call(stop);
        }
        radio::stop();
        if (task_ != nullptr) {
            g_task = nullptr;
            vTaskDelete(task_);
        }
        if (done_ != nullptr) vSemaphoreDelete(done_);
    }

    esp_err_t start() {
        done_ = xSemaphoreCreateBinary();
        if (done_ == nullptr) return ESP_ERR_NO_MEM;
        ESP_RETURN_ON_ERROR(radio::start(), kTag, "the radio does not start");
        const auto entry = [](void* self) { static_cast<Service*>(self)->run(); };
        if (xTaskCreate(entry, "nowseal", kStackSize, this, kPriority, &task_) != pdPASS) return ESP_ERR_NO_MEM;
        xSemaphoreTake(done_, portMAX_DELAY);
        return node_ != nullptr ? radio::listen(task_) : start_error_;
    }

    Node& node() { return *node_; }
    const EspHost& host() const { return host_; }

    // Runs f in the task and waits for it. Only one caller at a time.
    template <typename F>
    void call(F& f) {
        argument_ = &f;
        call_ = [](void* argument) { (*static_cast<F*>(argument))(); };
        xTaskNotifyGive(task_);
        xSemaphoreTake(done_, portMAX_DELAY);
    }

private:
    // Creating the node runs ML-KEM, which needs the stack of this task.
    esp_err_t create_node() {
        if (!crypto_init()) return ESP_FAIL;
        Secrets secrets;
        const esp_err_t err = load_secrets(secrets);
        if (err != ESP_OK) {
            ESP_LOGE(kTag, "cannot read or save the device secrets: %s", esp_err_to_name(err));
            return err;
        }

        const PeerPartition partition(kIdentity);
        Config config{.suite = {kIdentity, kSession}, .accepted_sessions = kAcceptedSessions, .timing = {}};
        config.timing.ping = CONFIG_NOWSEAL_PING_INTERVAL * 1000u;
        config.timing.swap = CONFIG_NOWSEAL_SWAP_INTERVAL * 1000u;
        node_ = Node::create(config, secrets, partition.list().peers, host_, now_ms());
        if (node_ == nullptr) return ESP_ERR_NO_MEM;

        log_identity(node_->identity());
        if (partition.list().problem != nullptr) {
            ESP_LOGW(kTag, "no peers: the peer list cannot be used (%s). Run tools/provision.py of nowseal",
                     partition.list().problem);
        } else if (node_->peer_count() == 0) {
            ESP_LOGW(kTag, "no peers: the peer list has no other device. Run tools/provision.py of nowseal");
        }
        return ESP_OK;
    }

    void run() {
        g_task = xTaskGetCurrentTaskHandle();
        start_error_ = create_node();
        xSemaphoreGive(done_);
        if (node_ == nullptr) vTaskSuspend(nullptr);  // the destructor deletes the task

        for (;;) {
            if (call_ != nullptr) {
                call_(argument_);
                call_ = nullptr;
                xSemaphoreGive(done_);
                if (stopped_) vTaskSuspend(nullptr);
            }
            // One frame per round, so that a flood of frames cannot keep API calls and timers waiting.
            const radio::Received received = radio::receive();
            if (!received.message.empty()) node_->receive(received.from, received.message, now_ms());
            if (const std::uint32_t frames = radio::take_overflow()) host_.on_overflow(frames);
            const std::uint64_t next = node_->poll(now_ms());
            if (received.message.empty()) ulTaskNotifyTake(pdTRUE, ticks_until(next));
        }
    }

    static TickType_t ticks_until(std::uint64_t time) {
        const std::uint64_t now = now_ms();
        const std::uint64_t wait = time > now ? std::min<std::uint64_t>(time - now, 60'000) : 0;
        return static_cast<TickType_t>((wait + portTICK_PERIOD_MS - 1) / portTICK_PERIOD_MS);
    }

    EspHost host_;
    std::unique_ptr<Node> node_;
    esp_err_t start_error_ = ESP_FAIL;
    TaskHandle_t task_ = nullptr;
    SemaphoreHandle_t done_ = nullptr;
    bool stopped_ = false;
    void* argument_ = nullptr;
    std::atomic<void (*)(void*)> call_ = nullptr;
};

std::mutex g_mutex;  // held by every caller outside the task
Service* g_service;

// Runs f(node) in the task. f returns esp_err_t.
template <typename F>
esp_err_t with_node(F f, bool wait_for_radio = false) {
    if (in_task()) return f(g_service->node());

    std::unique_lock lock(g_mutex);
    const std::uint64_t give_up = now_ms() + kRadioWait;
    while (g_service != nullptr && wait_for_radio && radio::busy() && now_ms() < give_up) {
        lock.unlock();  // for the other callers
        radio::wait_for_sent_frame();
        lock.lock();
    }
    if (g_service == nullptr) return ESP_ERR_INVALID_STATE;
    esp_err_t result = ESP_FAIL;
    auto call = [&] { result = f(g_service->node()); };
    g_service->call(call);
    return result;
}

Mac to_mac(const std::uint8_t* bytes) {
    Mac mac;
    std::copy_n(bytes, mac.size(), mac.begin());
    return mac;
}

esp_err_t to_esp(Status status) {
    switch (status) {
        case Status::ok:
            return ESP_OK;
        case Status::unknown_peer:
            return ESP_ERR_NOWSEAL_UNKNOWN_PEER;
        case Status::not_connected:
            return ESP_ERR_NOWSEAL_NOT_CONNECTED;
        case Status::queue_full:
            return ESP_ERR_NOWSEAL_QUEUE_FULL;
        case Status::too_long:
            return ESP_ERR_INVALID_SIZE;
        case Status::no_memory:
            return ESP_ERR_NO_MEM;
        case Status::busy:
            return ESP_ERR_NOT_FINISHED;
    }
    return ESP_FAIL;
}

}  // namespace
}  // namespace nowseal

using namespace nowseal;

esp_err_t nowseal_init(void) {
    if (in_task()) return ESP_ERR_INVALID_STATE;
    const std::lock_guard lock(g_mutex);
    if (g_service != nullptr) return ESP_ERR_INVALID_STATE;
    g_service = new (std::nothrow) Service;
    if (g_service == nullptr) return ESP_ERR_NO_MEM;
    const esp_err_t err = g_service->start();
    if (err != ESP_OK) {
        delete g_service;
        g_service = nullptr;
    }
    return err;
}

esp_err_t nowseal_deinit(void) {
    if (in_task()) return ESP_ERR_INVALID_STATE;
    const std::lock_guard lock(g_mutex);
    if (g_service == nullptr) return ESP_ERR_INVALID_STATE;
    delete g_service;
    g_service = nullptr;
    g_recv_cb = nullptr;
    g_event_cb = nullptr;
    return ESP_OK;
}

esp_err_t nowseal_register_recv_cb(nowseal_recv_cb_t cb) {
    g_recv_cb = cb;
    return ESP_OK;
}

esp_err_t nowseal_register_event_cb(nowseal_event_cb_t cb) {
    g_event_cb = cb;
    return ESP_OK;
}

esp_err_t nowseal_send(const uint8_t mac[6], const void* data, size_t len, nowseal_mode_t mode) {
    if (mac == nullptr || (data == nullptr && len > 0)) return ESP_ERR_INVALID_ARG;
    if (mode != NOWSEAL_DATAGRAM && mode != NOWSEAL_RELIABLE) return ESP_ERR_INVALID_ARG;
    const Bytes bytes(static_cast<const std::uint8_t*>(data), len);
    const Mode node_mode = mode == NOWSEAL_RELIABLE ? Mode::reliable : Mode::datagram;
    // Reliable messages are limited by their window.
    return with_node([&](Node& node) { return to_esp(node.send(to_mac(mac), bytes, node_mode, now_ms())); },
                     node_mode == Mode::datagram);
}

esp_err_t nowseal_connect(const uint8_t mac[6]) {
    if (mac == nullptr) return ESP_ERR_INVALID_ARG;
    return with_node([&](Node& node) { return to_esp(node.connect(to_mac(mac), now_ms())); });
}

esp_err_t nowseal_close(const uint8_t mac[6], size_t* unconfirmed) {
    if (mac == nullptr) return ESP_ERR_INVALID_ARG;
    std::size_t count = 0;
    const esp_err_t err = with_node([&](Node& node) { return to_esp(node.close(to_mac(mac), now_ms(), count)); });
    if (unconfirmed != nullptr) *unconfirmed = count;
    return err;
}

esp_err_t nowseal_swap_keys(const uint8_t mac[6]) {
    if (mac == nullptr) return ESP_ERR_INVALID_ARG;
    return with_node([&](Node& node) { return to_esp(node.swap(to_mac(mac), now_ms())); });
}

esp_err_t nowseal_get_peers(uint8_t macs[][6], size_t* count) {
    if (count == nullptr || (macs == nullptr && *count > 0)) return ESP_ERR_INVALID_ARG;
    return with_node([&](Node& node) {
        const std::size_t copied = std::min(*count, node.peer_count());
        for (std::size_t i = 0; i < copied; ++i) std::ranges::copy(node.peer(i), macs[i]);
        *count = node.peer_count();
        return ESP_OK;
    });
}

esp_err_t nowseal_get_drops(uint32_t counts[NOWSEAL_DROP_REASONS]) {
    if (counts == nullptr) return ESP_ERR_INVALID_ARG;
    return with_node([&](Node&) {
        g_service->host().copy_drops(counts);
        return ESP_OK;
    });
}
