// Encrypted, authenticated messages between ESP32 boards, without an access point.
// Every board finds its peers in a list that tools/provision.py writes to flash.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NOWSEAL_MAX_DATAGRAM 1442
#define NOWSEAL_MAX_RELIABLE 1438

#define ESP_ERR_NOWSEAL_BASE 0xA000  // not used by ESP-IDF, so esp_err_to_name() does not know these
#define ESP_ERR_NOWSEAL_UNKNOWN_PEER (ESP_ERR_NOWSEAL_BASE + 1)   // the address is not on the peer list
#define ESP_ERR_NOWSEAL_NOT_CONNECTED (ESP_ERR_NOWSEAL_BASE + 2)  // no open session
#define ESP_ERR_NOWSEAL_QUEUE_FULL (ESP_ERR_NOWSEAL_BASE + 3)     // too many unconfirmed reliable messages

typedef enum {
    NOWSEAL_DATAGRAM,  // sent once: fast, may be lost or arrive out of order
    NOWSEAL_RELIABLE,  // sent again until confirmed, delivered in order
} nowseal_mode_t;

typedef enum {
    NOWSEAL_CONNECTED,       // a session is open
    NOWSEAL_CONNECT_FAILED,  // an attempt to open one got no valid answer
    NOWSEAL_DISCONNECTED,    // the peer stopped answering
    NOWSEAL_CLOSED,          // the peer closed the session
    NOWSEAL_KEYS_SWAPPED,    // the open session has new keys
    NOWSEAL_SWAP_FAILED,     // the open session keeps its old keys for now
} nowseal_event_t;

// Both callbacks run in the nowseal task. They may call any function below except nowseal_init and nowseal_deinit.
typedef void (*nowseal_recv_cb_t)(const uint8_t mac[6], const uint8_t *data, size_t len);
typedef void (*nowseal_event_cb_t)(const uint8_t mac[6], nowseal_event_t event);

// Starts nowseal. Starts Wi-Fi in station mode too, unless the application already did. The application then has to
// set the channel itself: CONFIG_NOWSEAL_WIFI_CHANNEL is not used.
// nowseal takes over promiscuous mode with its callback, and the callback of esp_wifi_80211_tx(). An application that
// uses them has to set its own callbacks again after nowseal_deinit().
esp_err_t nowseal_init(void);
esp_err_t nowseal_deinit(void);

// Register before nowseal_init(), or messages that arrive before the callback is set are lost, reliable ones too.
// nowseal_deinit() forgets the callbacks.
esp_err_t nowseal_register_recv_cb(nowseal_recv_cb_t cb);
esp_err_t nowseal_register_event_cb(nowseal_event_cb_t cb);

// The data is copied. Without an open session this starts one: a reliable message waits for it,
// a datagram is dropped and the call returns ESP_ERR_NOWSEAL_NOT_CONNECTED. A longer message than the limit above gives
// ESP_ERR_INVALID_SIZE. While the radio is busy, a datagram can make the caller wait for about 100 ms.
esp_err_t nowseal_send(const uint8_t mac[6], const void *data, size_t len, nowseal_mode_t mode);

// Opens a session. The result arrives as an event, unless a session is already open.
// Call it after a restart if the peer may have messages waiting: the peer itself only tries again after a pause of up
// to a minute.
esp_err_t nowseal_connect(const uint8_t mac[6]);

// Ends the session. *unconfirmed (may be NULL) is the number of reliable messages whose fate is unknown.
esp_err_t nowseal_close(const uint8_t mac[6], size_t *unconfirmed);

// Replaces the keys of an open session now. This also happens by itself, every hour by default.
// ESP_ERR_NOT_FINISHED: a swap is still running, or the last one ended less than 20 seconds ago.
esp_err_t nowseal_swap_keys(const uint8_t mac[6]);

// Copies up to *count peer addresses and sets *count to the number of peers on the list.
esp_err_t nowseal_get_peers(uint8_t macs[][6], size_t *count);

// Why a received message was dropped. A few drops are normal when frames are lost and sent again.
typedef enum {
    NOWSEAL_DROP_MALFORMED,       // not a valid nowseal message
    NOWSEAL_DROP_UNKNOWN_SENDER,  // the address is not on the peer list
    NOWSEAL_DROP_WRONG_KEY,       // the key does not match the peer list, so the list may be out of date
    NOWSEAL_DROP_WRONG_SUITE,     // an ML-KEM strength that this device does not accept
    NOWSEAL_DROP_BAD_COOKIE,      // a Hello without a valid cookie
    NOWSEAL_DROP_BAD_TAG,         // changed, or sealed with other keys
    NOWSEAL_DROP_REPEATED,        // received before, or too old to tell
    NOWSEAL_DROP_UNEXPECTED,      // for a session that is not open, or an answer that nobody waits for
    NOWSEAL_DROP_EARLY,           // a reliable message before its turn. The peer sends it again
    NOWSEAL_DROP_BUSY,            // another handshake goes first, or there were too many
    NOWSEAL_DROP_NO_MEMORY,
    NOWSEAL_DROP_OVERFLOW,  // arrived faster than the nowseal task could take them
    NOWSEAL_DROP_REASONS,   // how many reasons there are
} nowseal_drop_t;

// Copies how many messages were dropped for each reason since nowseal_init(). To see them in the log, set
// CONFIG_LOG_MAXIMUM_LEVEL_DEBUG and call esp_log_level_set("nowseal", ESP_LOG_DEBUG): one line a second at most for
// each reason.
esp_err_t nowseal_get_drops(uint32_t counts[NOWSEAL_DROP_REASONS]);

#ifdef __cplusplus
}
#endif
