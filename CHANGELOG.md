# Changelog

## 0.1.0

First release.

- Sessions with ML-KEM (512, 768 or 1024) and X25519, encrypted with ChaCha20-Poly1305
- Datagram and reliable messages
- New keys every hour while messages keep flowing
- Peer list in flash, written by `tools/provision.py`

Tested on two ESP32-S3 boards next to each other. The other chips are only built. Nobody outside the project has reviewed the security.
