// Flash this to two boards, then run: python tools/provision.py PORT PORT
#include <stdio.h>

#include "esp_log.h"
#include "esp_mac.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nowseal.h"

static const char *TAG = "hello";

static void on_message(const uint8_t mac[6], const uint8_t *data, size_t len) {
    ESP_LOGI(TAG, "from " MACSTR ": %.*s", MAC2STR(mac), (int)len, (const char *)data);
}

static void on_event(const uint8_t mac[6], nowseal_event_t event) {
    static const char *const names[] = {"connected", "connect failed", "disconnected",
                                        "closed",    "keys swapped",   "swap failed"};
    ESP_LOGI(TAG, MACSTR " %s", MAC2STR(mac), names[event]);
}

void app_main(void) {
    ESP_ERROR_CHECK(nowseal_register_recv_cb(on_message));
    ESP_ERROR_CHECK(nowseal_register_event_cb(on_event));
    ESP_ERROR_CHECK(nowseal_init());

    uint8_t peer[1][6];
    size_t count = 1;
    ESP_ERROR_CHECK(nowseal_get_peers(peer, &count));
    if (count == 0) return;  // no peer list yet

    for (unsigned i = 0;; i++) {
        char text[40];
        int len = snprintf(text, sizeof(text), "hello %u, datagram", i);
        nowseal_send(peer[0], text, len, NOWSEAL_DATAGRAM);  // lost until the session is open
        len = snprintf(text, sizeof(text), "hello %u, reliable", i);
        esp_err_t err = nowseal_send(peer[0], text, len, NOWSEAL_RELIABLE);
        if (err != ESP_OK) ESP_LOGW(TAG, "not sent: 0x%x", err);
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}
