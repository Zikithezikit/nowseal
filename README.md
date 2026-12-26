# nowseal

Encrypted messages between ESP32 boards, straight over Wi-Fi radio and without an access point. The API is about as small as ESP-NOW's.

ESP-NOW can encrypt too, but you have to put the same keys on every board yourself, and [a recorded message can be sent again](https://github.com/espressif/esp-idf/issues/9544). With nowseal every board makes its own identity on first boot. Boards only talk to the boards on their list, agree on fresh keys with ML-KEM and X25519, replace those keys every hour, and drop anything that was changed or already received.

> nowseal is new and nobody outside the project has reviewed it. Don't protect anything important with it yet.

## Use it

You need ESP-IDF 6.1 or later. Add this to `idf_component.yml` in your `main` folder:

```yaml
dependencies:
  nowseal:
    git: https://github.com/Zikithezikit/nowseal.git
```

```c
#include "nowseal.h"

void on_message(const uint8_t mac[6], const uint8_t *data, size_t len) { /* ... */ }

nowseal_register_recv_cb(on_message);
nowseal_init();

nowseal_send(peer, "21.5", 4, NOWSEAL_DATAGRAM);     // fast, may get lost
nowseal_send(peer, "unlock", 6, NOWSEAL_RELIABLE);   // repeated until confirmed, in order
```

Your project also needs a flash partition for the list of boards. Copy [partitions.csv](examples/hello/partitions.csv) into it, or add this line to your own table:

```
nowseal, data, 0x40, , 0x1000, encrypted
```

Then select that table in `sdkconfig.defaults`. The copied one needs 4 MB of flash:

```
CONFIG_PARTITION_TABLE_CUSTOM=y
CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y
```

After the first `idf.py build` the script that writes the list is `managed_components/nowseal/tools/provision.py`. It does not work on a board that has flash encryption on, and nowseal has not been tested with flash encryption.

The rest of the API is in [nowseal.h](include/nowseal.h), and the settings are under `idf.py menuconfig`.

## Try it on two boards

The example is set up for the ESP32-S3. For another chip run `idf.py set-target esp32c6` (or `esp32` and so on) first. Your ports may have other names, such as `/dev/ttyUSB0`.

```bash
cd examples/hello
idf.py build
idf.py -p /dev/ttyACM0 flash
idf.py -p /dev/ttyACM1 flash
python ../../tools/provision.py /dev/ttyACM0 /dev/ttyACM1
idf.py -p /dev/ttyACM0 monitor
```

`provision.py` reads the identity of each board and writes the full list to all of them.

## Documents

- [How nowseal works](docs/how-nowseal-works.pdf), a short illustrated guide
- [Specification](docs/nowseal-specification.pdf), every message, rule and limit

## Tests

The protocol also builds on a PC. With CMake, pkg-config and libsodium installed:

```bash
cmake -S . -B build && cmake --build build && ctest --test-dir build
```

MIT license.
