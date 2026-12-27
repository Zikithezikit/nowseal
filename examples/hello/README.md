# hello

Two boards send each other a datagram and a reliable message every second. The project is set up for the ESP32-S3. For another chip run `idf.py set-target esp32c6` (or `esp32` and so on) first.

Flash both boards. Your ports may have other names, such as `/dev/ttyUSB0`:

```bash
idf.py build
idf.py -p /dev/ttyACM0 flash
idf.py -p /dev/ttyACM1 flash
```

Then introduce the boards to each other and watch one of them:

```bash
python managed_components/zikithezikit__nowseal/tools/provision.py /dev/ttyACM0 /dev/ttyACM1
idf.py -p /dev/ttyACM0 monitor
```

In a clone of the nowseal repository the script is `../../tools/provision.py`, and the folder of the clone must be called `nowseal`.
