// Reliable mode for one peer: a queue that repeats messages until they are confirmed, and the side that puts them
// back in order. Both work on the content after the kind byte and outlive the session.
#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>

#include "wire.hpp"

namespace nowseal {

using Stream = std::array<std::uint8_t, 8>;

inline constexpr std::size_t kWindow = 8;
inline constexpr std::size_t kQueueMessages = 32;
inline constexpr std::size_t kQueueBytes = 16 * 1024;
inline constexpr std::size_t kAckSize = 8;
inline constexpr std::size_t kResumeSize = 12;

// Says which of two records was sent later. Sessions with a peer are numbered in the order in which they open.
struct RecordPosition {
    std::uint32_t session;
    std::uint64_t counter;
    friend auto operator<=>(const RecordPosition&, const RecordPosition&) = default;
};

struct RetryPolicy {
    std::uint32_t wait;     // before the first repeat, doubled each time
    std::uint32_t repeats;  // before the peer may be lost
};

class RetryTimer {
public:
    void sent(std::uint64_t now, RetryPolicy policy);
    void send_again_now();
    bool was_sent() const { return was_sent_; }
    std::uint64_t due() const { return due_; }  // 0 until the first sending
    // All repeats are used up, and nothing valid has arrived from the peer since this round of them began.
    bool given_up(std::uint64_t now, std::uint64_t last_heard, RetryPolicy policy) const;

private:
    bool was_sent_ = false;
    std::uint32_t repeats_ = 0;
    std::uint64_t round_began_ = 0;
    std::uint64_t due_ = 0;
};

class Sender {
public:
    explicit Sender(RetryPolicy policy) : policy_(policy) {}

    Status send(Bytes data);  // ok, too_long, queue_full or no_memory
    bool empty() const { return count_ == 0; }

    // A new stream needs 8 random bytes. next() returns nothing until it has them.
    bool needs_stream() const { return !has_stream_ && count_ > 0; }
    void start_stream(const Stream& random);

    struct Content {
        Kind kind;  // resume or reliable
        std::size_t size;
    };
    // Writes the next record that is due to out, which holds at least 4 + kMaxReliable bytes. Call it until it returns
    // nothing, and only while a session is open.
    std::optional<Content> next(std::uint64_t now, MutBytes out);
    std::uint64_t due() const;  // when next() has something to send, 0 for now
    // Ask before next(), which otherwise starts another round of repeats.
    bool peer_lost(std::uint64_t now, std::uint64_t last_heard) const;

    void on_ack(Bytes content, RecordPosition position);

    void keys_swapped();   // after a hot swap: send what is unconfirmed again
    void session_ended();  // lost, closed by the peer, or replaced after a clear handshake: keep the queue
    std::size_t close();   // closed by the application: empty the queue, return how many were unconfirmed

private:
    friend struct SenderTest;

    struct Flight {
        RetryTimer timer;
        bool held = false;  // the receiver has it, but not everything before it
    };

    Flight& flight(std::size_t index) { return flights_[(head_ + index) % kWindow]; }
    const Flight& flight(std::size_t index) const { return flights_[(head_ + index) % kWindow]; }
    std::size_t sendable() const;
    void remove_first();
    void end_stream();

    RetryPolicy policy_;
    std::array<Buffer, kQueueMessages> queue_;
    std::array<Flight, kWindow> flights_;  // for the first messages of the queue
    std::size_t head_ = 0;
    std::size_t count_ = 0;
    std::size_t bytes_ = 0;

    Stream stream_{};
    bool has_stream_ = false;
    bool resumed_ = false;  // the peer has confirmed the Resume
    RetryTimer resume_timer_;
    std::uint64_t lowest_ = 1;  // number of the first message in the queue. 64 bits, because numbers do not wrap
    std::uint64_t highest_sent_ = 0;
    std::optional<RecordPosition> newest_ack_;
};

class Receiver {
public:
    enum class Arrival : std::uint8_t {
        dropped,  // no ACK
        kept,     // held or a repeat: send an ACK
        deliver,  // the message is content.subspan(4): deliver it, then everything from pop(), then send an ACK
    };
    Arrival on_reliable(Bytes content);
    // The next held message whose turn has come, or an empty Buffer. It counts as delivered from now on, so the
    // application may close the session while it handles the message.
    Buffer pop();

    bool on_resume(Bytes content, RecordPosition position);  // true: send an ACK
    std::array<std::uint8_t, kAckSize> ack() const;

    // Lost, closed, or replaced after a clear handshake, but not after a hot swap.
    void session_ended();

private:
    Buffer& slot(std::uint32_t number) { return held_[number % kWindow]; }

    std::optional<Stream> stream_;
    bool resumed_ = false;
    RecordPosition resume_position_{};
    std::uint32_t cumulative_ = 0;
    std::array<Buffer, kWindow> held_;  // by number % kWindow, only numbers above cumulative_
};

}  // namespace nowseal
