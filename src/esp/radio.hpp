// Sends and receives nowseal messages in vendor-specific action frames.
#pragma once

#include "crypto.hpp"
#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "node.hpp"

namespace nowseal::radio {

struct Received {
    Mac from;
    Bytes message;  // empty if nothing is waiting. Valid until the next call
};

// Turns Wi-Fi on, unless the application already did.
esp_err_t start();
// Starts to receive, and notifies the task for each frame.
esp_err_t listen(TaskHandle_t task);
void stop();

Mac own_mac();
Received receive();
// Frames lost since the last call, because they arrived faster than the nowseal task could take them.
std::uint32_t take_overflow();
void send(const Mac& to, Bytes message);
// The driver has enough frames for now. A caller outside the nowseal task can wait until one is sent.
bool busy();
void wait_for_sent_frame();

}  // namespace nowseal::radio
