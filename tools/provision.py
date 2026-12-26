#!/usr/bin/env python3
"""Tell boards about each other: read the identity of each board and write the same peer list to all of them.

Flash firmware that calls nowseal_init() to every board first. Then, in the ESP-IDF environment:

    python provision.py /dev/ttyACM0 /dev/ttyACM1

With --list FILE the list is also kept in a text file. Boards that are in the file but not connected stay on
the list, so a new board can be added later. The old boards talk to it once they get the new list too.
"""
import argparse
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

import serial

IDENTITY = re.compile(r"nowseal: device ((?:[0-9a-f]{2}:){5}[0-9a-f]{2}) ml-kem-(512|768|1024) ([0-9a-f]{64})")
STRENGTHS = {512: 1, 768: 2, 1024: 3}
BOOT_TIMEOUT = 15  # seconds
# Assumes the default CONFIG_PARTITION_TABLE_OFFSET.
TABLE_OFFSET = 0x8000
TABLE_SIZE = 0xC00


def read_identity(port):
    """Reset the board and return (mac, strength, hash) from its log."""
    try:
        with serial.Serial(port, 115200, timeout=0.5) as board:
            board.dtr = False  # keeps the chip out of its bootloader
            board.rts = True
            time.sleep(0.1)
            board.reset_input_buffer()
            board.rts = False
            end = time.monotonic() + BOOT_TIMEOUT
            while time.monotonic() < end:
                match = IDENTITY.search(board.readline().decode(errors="replace"))
                if match:
                    return match[1], int(match[2]), match[3]
    except serial.SerialException as error:
        sys.exit(f"{port}: cannot use the port: {error}")
    sys.exit(f"{port}: no nowseal identity in the log after {BOOT_TIMEOUT} s. Is firmware that calls nowseal_init() "
             "flashed, does its log go to this port at 115200 baud, and is the log level at least Info?")


def esptool(port, *arguments):
    command = [sys.executable, "-m", "esptool", "--port", port, "--baud", "460800", *map(str, arguments)]
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.returncode != 0:
        sys.exit(f"{port}: esptool failed:\n{result.stdout}")


def find_partition(port, folder):
    """Return (offset, size) of the "nowseal" partition."""
    path = Path(folder, "table.bin")
    esptool(port, "read-flash", hex(TABLE_OFFSET), hex(TABLE_SIZE), path)
    table = path.read_bytes()
    if table[:2] != b"\xaa\x50":
        sys.exit(f"{port}: no readable partition table at {TABLE_OFFSET:#x}. This script does not work "
                 "while flash encryption is on")
    for start in range(0, len(table), 32):
        magic, _, _, offset, size, label, _ = struct.unpack("<2sBBII16sI", table[start:start + 32])
        if magic == b"\xaa\x50" and label.rstrip(b"\0") == b"nowseal":
            return offset, size
    sys.exit(f'{port}: the partition table has no "nowseal" partition. Add this line to partitions.csv and flash '
             "again:\nnowseal, data, 0x40, , 0x1000, encrypted")


def load_list(path):
    """Return {mac: (strength, hash)}."""
    peers = {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        match = re.fullmatch(r"((?:[0-9a-f]{2}:){5}[0-9a-f]{2}) (512|768|1024) ([0-9a-f]{64})", line.strip().lower())
        if not match:
            sys.exit(f"{path}, line {number}: expected a MAC address, 512, 768 or 1024, and 64 hex digits")
        peers[match[1]] = int(match[2]), match[3]
    return peers


def save_list(path, peers):
    lines = ["# nowseal peer list: MAC address, ML-KEM set, SHA-256 of the public key"]
    lines += [f"{mac} {strength} {digest}" for mac, (strength, digest) in peers.items()]
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text("\n".join(lines) + "\n")
    os.replace(temporary, path)


def build_partition(peers):
    strengths = {strength for strength, _ in peers.values()}
    if len(strengths) > 1:
        lines = "\n".join(f"  {mac} uses ML-KEM-{strength}" for mac, (strength, _) in peers.items())
        sys.exit("All devices of a network need the same identity strength (menuconfig, nowseal):\n" + lines)
    data = struct.pack("<4sBBH", b"NSPL", 1, STRENGTHS[strengths.pop()], len(peers))
    for mac, (_, digest) in peers.items():
        data += bytes.fromhex(mac.replace(":", "") + digest)
    return data + struct.pack("<I", zlib.crc32(data))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("ports", metavar="PORT", nargs="+", help="serial port of a board")
    parser.add_argument("--list", metavar="FILE", type=Path, help="text file that keeps the list")
    arguments = parser.parse_args()

    peers = load_list(arguments.list) if arguments.list and arguments.list.exists() else {}
    connected = set()
    for port in arguments.ports:
        mac, strength, digest = read_identity(port)
        print(f"{port}: {mac} ml-kem-{strength} {digest}")
        if mac in connected:
            sys.exit(f"{port}: this board is already connected through another port")
        if mac in peers and peers[mac] != (strength, digest):
            print(f"{port}: this board has a new identity, the old one is replaced")
        connected.add(mac)
        peers[mac] = strength, digest
    data = build_partition(peers)

    with tempfile.TemporaryDirectory() as folder:
        partitions = [find_partition(port, folder) for port in arguments.ports]
        for port, (_, size) in zip(arguments.ports, partitions):
            if len(data) > size:
                sys.exit(f"{port}: {len(peers)} devices need {len(data)} bytes, but the partition has {size}")
        if arguments.list:
            save_list(arguments.list, peers)
        image = Path(folder, "peers.bin")
        image.write_bytes(data)
        for port, (offset, _) in zip(arguments.ports, partitions):
            esptool(port, "write-flash", hex(offset), image)
            print(f"{port}: list with {len(peers)} devices written")

    absent = [mac for mac in peers if mac not in connected]
    if absent:
        print("Not connected, so these still have their old list:", ", ".join(absent))
    if len(peers) == 1:
        print("There is only one device on the list, so it has nobody to talk to yet.")


if __name__ == "__main__":
    main()
