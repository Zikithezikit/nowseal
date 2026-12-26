#include "reliable.hpp"

#include <algorithm>
#include <limits>
#include <utility>

#include "bytes.hpp"

namespace nowseal {

namespace {
constexpr std::uint64_t kLastNumber = std::numeric_limits<std::uint32_t>::max();
}

void RetryTimer::sent(std::uint64_t now, RetryPolicy policy) {
    if (due_ == 0 || repeats_ == policy.repeats) {
        repeats_ = 0;
        round_began_ = now;
    } else {
        ++repeats_;
    }
    was_sent_ = true;
    due_ = now + (std::uint64_t{policy.wait} << repeats_);
}

void RetryTimer::send_again_now() { due_ = 0; }

bool RetryTimer::given_up(std::uint64_t now, std::uint64_t last_heard, RetryPolicy policy) const {
    // A message is often sent in answer to one that arrived in the same millisecond, which proves nothing.
    return was_sent_ && due_ != 0 && now >= due_ && repeats_ == policy.repeats && last_heard <= round_began_;
}

Status Sender::send(Bytes data) {
    if (data.size() > kMaxReliable) return Status::too_long;
    if (count_ == kQueueMessages || bytes_ + data.size() > kQueueBytes) return Status::queue_full;
    Buffer copy(data);
    if (!copy) return Status::no_memory;
    queue_[(head_ + count_) % kQueueMessages] = std::move(copy);
    ++count_;
    bytes_ += data.size();
    return Status::ok;
}

void Sender::start_stream(const Stream& random) {
    stream_ = random;
    has_stream_ = true;
}

std::size_t Sender::sendable() const {
    if (!has_stream_ || !resumed_) return 0;
    return static_cast<std::size_t>(std::min<std::uint64_t>({count_, kWindow, kLastNumber - lowest_ + 1}));
}

std::optional<Sender::Content> Sender::next(std::uint64_t now, MutBytes out) {
    if (!has_stream_ || count_ == 0) return std::nullopt;
    if (!resumed_) {
        if (now < resume_timer_.due()) return std::nullopt;
        std::ranges::copy(stream_, out.begin());
        store_le32(out.subspan<8, 4>(), static_cast<std::uint32_t>(lowest_));
        resume_timer_.sent(now, policy_);
        return Content{Kind::resume, kResumeSize};
    }
    for (std::size_t i = 0; i < sendable(); ++i) {
        Flight& f = flight(i);
        if (f.held || now < f.timer.due()) continue;
        const Bytes data = queue_[(head_ + i) % kQueueMessages].bytes();
        store_le32(out.first<4>(), static_cast<std::uint32_t>(lowest_ + i));
        std::ranges::copy(data, out.subspan(4).begin());
        f.timer.sent(now, policy_);
        highest_sent_ = std::max(highest_sent_, lowest_ + i);
        return Content{Kind::reliable, 4 + data.size()};
    }
    return std::nullopt;
}

std::uint64_t Sender::due() const {
    if (count_ == 0) return kNever;
    if (!resumed_) return resume_timer_.due();
    std::uint64_t earliest = kNever;
    for (std::size_t i = 0; i < sendable(); ++i) {
        if (!flight(i).held) earliest = std::min(earliest, flight(i).timer.due());
    }
    return earliest;
}

bool Sender::peer_lost(std::uint64_t now, std::uint64_t last_heard) const {
    if (!resumed_) return resume_timer_.given_up(now, last_heard, policy_);
    for (std::size_t i = 0; i < sendable(); ++i) {
        if (!flight(i).held && flight(i).timer.given_up(now, last_heard, policy_)) return true;
    }
    return false;
}

void Sender::on_ack(Bytes content, RecordPosition position) {
    if (content.size() != kAckSize || !has_stream_) return;
    const std::uint64_t cumulative = load_le32(content.first<4>());
    const std::uint32_t bitmap = load_le32(content.subspan<4, 4>());
    if (cumulative > highest_sent_) return;  // left over from an earlier stream
    if (!resumed_) {
        if (!resume_timer_.was_sent() || cumulative + 1 < lowest_) return;
        resumed_ = true;
    }
    while (lowest_ <= cumulative) remove_first();
    if (lowest_ > kLastNumber) {
        end_stream();
        return;
    }

    if (position <= newest_ack_) return;
    newest_ack_ = position;
    for (std::size_t i = 0; i < sendable(); ++i) {
        const std::uint64_t number = lowest_ + i;
        const bool covered = number >= cumulative + 2 && number < cumulative + 2 + 32;
        flight(i).held = covered && flight(i).timer.was_sent() && (bitmap >> (number - cumulative - 2) & 1);
    }
}

void Sender::keys_swapped() {
    resume_timer_.send_again_now();
    for (Flight& f : flights_) f.timer.send_again_now();
}

void Sender::session_ended() {
    resumed_ = false;
    resume_timer_ = {};
    flights_ = {};
}

std::size_t Sender::close() {
    const std::size_t unconfirmed = count_;
    while (count_ > 0) remove_first();
    end_stream();
    return unconfirmed;
}

void Sender::remove_first() {
    Buffer& first = queue_[head_];
    bytes_ -= first.size();
    first = {};
    flight(0) = {};
    head_ = (head_ + 1) % kQueueMessages;
    --count_;
    ++lowest_;
}

// Messages that are still waiting get numbers in the next stream.
void Sender::end_stream() {
    has_stream_ = false;
    lowest_ = 1;
    highest_sent_ = 0;
    session_ended();
}

Receiver::Arrival Receiver::on_reliable(Bytes content) {
    if (!resumed_ || content.size() < 4 || content.size() > 4 + kMaxReliable) return Arrival::dropped;
    const std::uint32_t number = load_le32(content.first<4>());
    if (number == 0) return Arrival::dropped;
    if (number <= cumulative_) return Arrival::kept;
    if (number - cumulative_ > kWindow) return Arrival::dropped;
    if (slot(number)) return Arrival::kept;
    if (number == cumulative_ + 1) {
        cumulative_ = number;
        return Arrival::deliver;
    }
    slot(number) = Buffer(content.subspan(4));
    return slot(number) ? Arrival::kept : Arrival::dropped;
}

Buffer Receiver::pop() {
    Buffer message = std::move(slot(cumulative_ + 1));
    if (message) ++cumulative_;
    return message;
}

bool Receiver::on_resume(Bytes content, RecordPosition position) {
    if (content.size() != kResumeSize) return false;
    Stream stream;
    std::ranges::copy(content.first<8>(), stream.begin());
    const std::uint32_t first = load_le32(content.subspan<8, 4>());
    if (first == 0) return false;

    // A late copy of an earlier Resume must not bring its stream back.
    if (resumed_ && (stream == stream_ || position < resume_position_)) return true;
    if (stream != stream_) {
        stream_ = stream;
        cumulative_ = first - 1;
    }
    held_ = {};
    resumed_ = true;
    resume_position_ = position;
    return true;
}

std::array<std::uint8_t, kAckSize> Receiver::ack() const {
    std::uint32_t bitmap = 0;
    for (std::uint32_t i = 0; i < kWindow - 1; ++i) {
        if (held_[(cumulative_ + 2 + i) % kWindow]) bitmap |= 1u << i;
    }
    std::array<std::uint8_t, kAckSize> out;
    store_le32(std::span(out).first<4>(), cumulative_);
    store_le32(std::span(out).subspan<4, 4>(), bitmap);
    return out;
}

void Receiver::session_ended() {
    resumed_ = false;
    held_ = {};
}

}  // namespace nowseal
