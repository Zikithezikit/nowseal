// The whole protocol for one device, without any ESP-IDF code. The owner feeds it frames and time.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

#include "crypto.hpp"

namespace nowseal {

using Mac = std::array<std::uint8_t, 6>;

struct Suite {
    Strength identity = Strength::k768;
    Strength session = Strength::k768;
    friend bool operator==(const Suite&, const Suite&) = default;
};

struct PeerEntry {
    Mac mac;
    Hash hash;
};

enum class Event : std::uint8_t { connected, connect_failed, disconnected, closed, keys_swapped, swap_failed };
// Why a message from outside was ignored. nowseal.h explains each one.
enum class Drop : std::uint8_t {
    malformed,
    unknown_sender,
    wrong_key,
    wrong_suite,
    bad_cookie,
    bad_tag,
    repeated,
    unexpected,
    early,
    busy,
    no_memory,
    overflow,
};
enum class Mode : std::uint8_t { datagram, reliable };
enum class Status : std::uint8_t { ok, unknown_peer, not_connected, queue_full, too_long, no_memory, busy };

// Milliseconds, from "Timers and limits" in the specification.
struct Timing {
    std::uint32_t retry = 300;
    std::uint32_t retries = 4;
    // Reliable messages wait longer: with full windows in both directions one round trip takes 200 ms or more.
    std::uint32_t resend = 500;
    std::uint32_t resends = 3;
    std::uint32_t pending = 10'000;
    std::uint32_t hold = 2'000;
    std::uint32_t reassembly = 200;
    std::uint32_t cookie_epoch = 10'000;
    std::uint32_t ping = 30'000;
    std::uint32_t swap = 3'600'000;
    std::uint32_t swap_fallback = 60'000;
    std::uint32_t overlap = 20'000;
    std::uint32_t reconnect_min = 1'000;
    std::uint32_t reconnect_max = 60'000;
};

struct Config {
    Suite suite;                     // used when this device connects
    std::uint8_t accepted_sessions;  // bit (1 << Strength) for each session set accepted from others
    Timing timing;
};

// What the node needs from its surroundings.
class Host {
public:
    virtual ~Host() = default;
    virtual void transmit(const Mac& to, Bytes message) = 0;  // a nowseal message, from the type byte on
    virtual void entropy(MutBytes out) = 0;                   // hardware random bytes
    // The callbacks may call the public functions of Node.
    virtual void on_message(const Mac& from, Bytes data) = 0;
    virtual void on_event(const Mac& peer, Event event) = 0;
    // Only for diagnosis, and must not call Node. The sender address may be forged.
    virtual void on_drop(const Mac& /*from*/, Drop /*reason*/) {}
};

struct Secrets {
    std::array<std::uint8_t, kem::kSeedSize> seed;
    Key coin;
    ~Secrets() { wipe(seed); }
};

// First boot only: makes the two long-term secrets from 48 hardware bytes.
Secrets make_secrets(std::span<const std::uint8_t, 48> entropy);

class Node {
public:
    // nullptr if there is not enough memory or a parameter set is not compiled in.
    // The device's own entry in peers is skipped. now is any millisecond clock that starts near 0 at boot.
    static std::unique_ptr<Node> create(const Config& config, const Secrets& secrets, std::span<const PeerEntry> peers,
                                        Host& host, std::uint64_t now);
    virtual ~Node() = default;

    virtual const Hash& identity() const = 0;  // H(ek) of this device
    virtual std::size_t peer_count() const = 0;
    virtual Mac peer(std::size_t index) const = 0;

    virtual void receive(const Mac& from, Bytes message, std::uint64_t now) = 0;
    // Runs due timers. Returns the time at which it wants to be called again.
    virtual std::uint64_t poll(std::uint64_t now) = 0;

    virtual Status connect(const Mac& peer, std::uint64_t now) = 0;  // ok if already open or connecting
    virtual Status send(const Mac& peer, Bytes data, Mode mode, std::uint64_t now) = 0;
    virtual Status swap(const Mac& peer, std::uint64_t now) = 0;
    virtual Status close(const Mac& peer, std::uint64_t now, std::size_t& unconfirmed) = 0;
};

}  // namespace nowseal
