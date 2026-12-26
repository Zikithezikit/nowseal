// What a device remembers about its peers: sessions, handshakes and timers.
#pragma once

#include <memory>
#include <new>
#include <optional>
#include <utility>

#include "handshake.hpp"
#include "reliable.hpp"
#include "replay_window.hpp"
#include "wire.hpp"

namespace nowseal {

using Cookie = std::array<std::uint8_t, kCookieSize>;

template <typename T, typename... Args>
std::unique_ptr<T> make(Args&&... args) {
    return std::unique_ptr<T>(new (std::nothrow) T(std::forward<Args>(args)...));
}

template <std::size_t kCount>
class RateLimit {
public:
    bool ready(std::uint64_t now) const { return now >= free_at_[next_]; }
    void count(std::uint64_t now) {
        free_at_[next_] = now + 1000;
        next_ = (next_ + 1) % kCount;
    }

private:
    std::array<std::uint64_t, kCount> free_at_{};
    std::size_t next_ = 0;
};

// Unfinished messages for the responder.
struct Inbox {
    explicit Inbox(std::uint32_t timeout) : request(timeout), hello(timeout) {}
    std::uint64_t poll(std::uint64_t now) { return std::min(request.poll(now), hello.poll(now)); }

    Reassembly request, hello;
};

struct Session {
    Session(const Sid& id, Suite s, bool started_here, const TrafficKeys& keys, std::uint32_t reassembly)
        : sid(id),
          suite(s),
          initiator(started_here),
          tx(started_here ? keys.from_initiator : keys.from_responder),
          rx(started_here ? keys.from_responder : keys.from_initiator),
          inbox(reassembly) {}

    Sid sid;
    Suite suite;
    bool initiator;
    Key tx, rx;
    std::uint64_t counter = 0;  // of the next record to send
    ReplayWindow window;
    std::uint32_t number = 0;  // given when the session opens

    // The newest swap request of the peer, and the lowest record counter it came with.
    Inbox inbox;
    std::optional<Sid> swap_sid;
    std::uint64_t swap_floor = 0;
    bool swap_answered = false;
};

// Our own attempt to open a session: Key request, then Hello, then Proof.
struct Attempt {
    Attempt(Suite s, std::uint32_t reassembly) : suite(s), key_reply(reassembly), reply(reassembly) {}

    Sid sid{};
    Suite suite;
    RetryTimer timer;
    Reassembly key_reply, reply;

    std::optional<Initiator> secrets;
    Buffer hello;
    std::array<Cookie, 4> cookies{};
    std::size_t cookie_count = 0;  // all that arrived, the last four are kept
    std::size_t cookie_turn = 0;   // of the next Hello

    std::unique_ptr<Session> session;  // from the Reply on
    std::uint64_t deadline = 0;
    bool probing = false;  // a swap without an Answer: asking in the old session whether the peer has switched
};

// An attempt of the peer that we have answered, until its Proof.
struct Pending {
    Sid sid;
    std::uint64_t digest;  // of a clear Hello
    std::uint64_t opened;
    std::optional<std::uint64_t> replied;
    Buffer reply;
    std::unique_ptr<Session> session;
};

struct Track {
    std::unique_ptr<Attempt> attempt;
    std::unique_ptr<Pending> pending;
};

struct Peer {
    Mac mac{};
    Hash hash{};
    Buffer ek;
    bool has_ek = false;

    std::unique_ptr<Session> current, draining;
    std::uint64_t drained_at = 0;
    Track clear, swap;
    std::optional<Inbox> inbox;  // for clear messages, always set
    RateLimit<2> work;           // clear Hellos that reach decapsulation

    std::uint32_t sessions = 0;
    std::uint64_t last_heard = 0;
    RetryTimer ping;
    std::uint64_t next_swap = kNever;

    Suite suite;  // of the last session
    std::uint64_t reconnect_at = kNever;
    std::uint64_t reconnect_wait = 0;
    std::unique_ptr<Sender> sender;
    std::unique_ptr<Receiver> receiver;

    bool waiting() const { return sender && !sender->empty(); }
    bool is_open(std::uint32_t number) const { return current && current->number == number; }
    Track& track(bool swapping) { return swapping ? swap : clear; }
};

template <typename T>
bool owns(const std::unique_ptr<T>& handshake, const Session& session) {
    return handshake && handshake->session.get() == &session;
}

template <typename T>
bool has_sid(const std::unique_ptr<T>& holder, const Sid& sid) {
    return holder && holder->sid == sid;
}

}  // namespace nowseal
