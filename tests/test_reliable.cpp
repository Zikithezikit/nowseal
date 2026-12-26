#undef NDEBUG
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <optional>
#include <random>
#include <vector>

#include "bytes.hpp"
#include "reliable.hpp"
#include "replay_window.hpp"

using namespace nowseal;
using Data = std::vector<std::uint8_t>;
using Arrival = Receiver::Arrival;

namespace nowseal {
struct SenderTest {
    // As if the current stream had already carried this many messages. The queue must be empty.
    static void skip_to(Sender& s, std::uint64_t lowest) {
        s.lowest_ = lowest;
        s.highest_sent_ = lowest - 1;
    }
    static std::uint32_t queued(const Sender& s) { return static_cast<std::uint32_t>(s.count_); }
};
}  // namespace nowseal

static bool out_of_memory = false;

void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
    return out_of_memory ? nullptr : ::operator new[](size);
}

static constexpr RetryPolicy kPolicy{250, 4};
static constexpr Stream kStream{1, 2, 3, 4, 5, 6, 7, 8};
static constexpr Stream kOtherStream{8, 7, 6, 5, 4, 3, 2, 1};

static Data ack_of(std::uint32_t cumulative, std::uint32_t bitmap = 0) {
    Data d(8);
    store_le32(std::span(d).first<4>(), cumulative);
    store_le32(std::span(d).subspan<4, 4>(), bitmap);
    return d;
}

static Data resume_of(const Stream& stream, std::uint32_t first) {
    Data d(12);
    std::ranges::copy(stream, d.begin());
    store_le32(std::span(d).subspan<8, 4>(), first);
    return d;
}

static Data reliable_of(std::uint32_t number, Data message = {}) {
    Data d(4);
    store_le32(std::span(d).first<4>(), number);
    d.insert(d.end(), message.begin(), message.end());
    return d;
}

struct Sent {
    Kind kind;
    Data content;
    std::uint32_t number() const { return load_le32(std::span(content).first<4>()); }
};

static std::optional<Sent> next(Sender& s, std::uint64_t now) {
    Data out(4 + kMaxReliable);
    const auto content = s.next(now, out);
    if (!content) {
        assert(s.due() > now || s.needs_stream());
        return std::nullopt;
    }
    out.resize(content->size);
    return Sent{content->kind, out};
}

static std::vector<std::uint32_t> numbers(Sender& s, std::uint64_t now) {
    std::vector<std::uint32_t> result;
    while (const auto sent = next(s, now)) {
        assert(sent->kind == Kind::reliable);
        result.push_back(sent->number());
    }
    return result;
}

using Numbers = std::vector<std::uint32_t>;

// A sender with a stream, whose Resume is confirmed.
static Sender ready(int messages) {
    Sender s(kPolicy);
    for (int i = 0; i < messages; ++i) assert(s.send(Data{static_cast<std::uint8_t>(i)}) == Status::ok);
    s.start_stream(kStream);
    if (messages > 0) {
        assert(next(s, 0)->kind == Kind::resume);
        s.on_ack(ack_of(0), {0, 0});
    }
    return s;
}

static void test_first_message() {
    Sender s(kPolicy);
    assert(s.empty() && !s.needs_stream() && s.due() == kNever && !next(s, 0));
    assert(s.send(Data{0xaa, 0xbb}) == Status::ok);
    assert(!s.empty() && s.needs_stream() && s.due() == 0 && !next(s, 5));
    s.start_stream(kStream);
    assert(!s.needs_stream());

    const auto resume = next(s, 5);
    assert(resume->kind == Kind::resume && resume->content == (Data{1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0}));
    assert(!next(s, 5) && s.due() == 255);
    assert(!next(s, 254) && next(s, 255)->kind == Kind::resume);

    s.on_ack(ack_of(1), {0, 0});  // nothing was sent in this stream yet
    assert(!next(s, 256));
    s.on_ack(ack_of(0), {0, 1});
    const auto message = next(s, 256);
    assert(message->kind == Kind::reliable && message->content == (Data{1, 0, 0, 0, 0xaa, 0xbb}));
    s.on_ack(ack_of(1), {0, 2});
    assert(s.empty() && s.due() == kNever && !next(s, 100000));
    // The Resume stays confirmed.
    assert(s.send({}) == Status::ok && next(s, 300)->content == (Data{2, 0, 0, 0}));
}

static void test_queue_limits() {
    Sender s(kPolicy);
    assert(s.send(Data(1439)) == Status::too_long);
    for (int i = 0; i < 11; ++i) assert(s.send(Data(1438)) == Status::ok);
    assert(s.send(Data(16384 - 11 * 1438 + 1)) == Status::queue_full);
    assert(s.send(Data(16384 - 11 * 1438)) == Status::ok);
    assert(s.send(Data(1)) == Status::queue_full);
    assert(s.send({}) == Status::ok);
    assert(s.close() == 13);

    s = ready(32);
    assert(s.send({}) == Status::queue_full);
    assert(numbers(s, 0).size() == 8);
    s.on_ack(ack_of(1), {0, 1});
    assert(s.send({}) == Status::ok && s.send({}) == Status::queue_full);
}

static void test_window() {
    Sender s = ready(20);
    assert(numbers(s, 0) == (Numbers{1, 2, 3, 4, 5, 6, 7, 8}));
    s.on_ack(ack_of(0, 0x7f), {0, 1});  // 2 to 8 are held, but the window starts at the missing one
    assert(numbers(s, 10).empty() && s.due() == 250);
    assert(numbers(s, 250) == Numbers{1});
    s.on_ack(ack_of(3), {0, 2});
    assert(numbers(s, 251) == (Numbers{4, 5, 6, 7, 8, 9, 10, 11}));
    s.on_ack(ack_of(12), {0, 3});  // never sent
    s.on_ack(Data(7), {0, 4});
    s.on_ack(Data(9), {0, 4});
    assert(numbers(s, 252).empty());
    s.on_ack(ack_of(11), {0, 5});
    assert(numbers(s, 253).front() == 12);
}

static void test_bitmap() {
    Sender s = ready(4);
    numbers(s, 0);
    s.on_ack(ack_of(0, 0b101), {3, 10});  // holds 2 and 4
    assert(numbers(s, 250) == (Numbers{1, 3}));
    s.on_ack(ack_of(0, 0b111), {3, 9});  // an older one arrives late, also from an earlier session
    s.on_ack(ack_of(0, 0b111), {2, 99});
    assert(numbers(s, 750) == (Numbers{1, 3}));
    s.on_ack(ack_of(0, 0b010), {4, 0});  // the newest one counts, although it holds less
    assert(numbers(s, 751) == (Numbers{2, 4}));
    s.on_ack(ack_of(1), {3, 11});  // a late cumulative number still counts
    assert(numbers(s, 5000) == (Numbers{2, 4}));
    assert(!s.empty());
}

static void test_retry_times_and_lost_peer() {
    for (const bool heard : {false, true}) {
        Sender s = ready(1);
        const std::uint64_t start = 1000, last_heard = heard ? start + 1 : start;
        for (std::uint64_t t : {0, 250, 750, 1750, 3750}) {
            assert(s.due() <= start + t && !s.peer_lost(start + t, last_heard));
            assert(numbers(s, start + t) == Numbers{1});
        }
        assert(s.due() == start + 7750 && !s.peer_lost(start + 7749, last_heard));
        assert(s.peer_lost(start + 7750, last_heard) == !heard);
        if (!heard) continue;
        for (std::uint64_t t : {7750, 8000, 8500, 9500, 11500}) assert(numbers(s, start + t) == Numbers{1});
        // Another round. Only what arrives after its start proves that the peer is still there.
        assert(s.due() == start + 15500 && !s.peer_lost(start + 15499, last_heard));
        assert(s.peer_lost(start + 15500, start + 7750) && !s.peer_lost(start + 15500, start + 7751));
    }

    // The same for a Resume, and not for a message that the receiver holds.
    Sender s(kPolicy);
    s.send({});
    s.start_stream(kStream);
    for (std::uint64_t t : {0, 250, 750, 1750, 3750}) assert(next(s, t)->kind == Kind::resume);
    assert(!s.peer_lost(7749, 0) && s.peer_lost(7750, 0) && !s.peer_lost(7750, 1));

    s = ready(2);
    for (std::uint64_t t : {0, 250, 750, 1750, 3750}) assert(numbers(s, t).size() == 2);
    s.on_ack(ack_of(0, 1), {0, 1});
    s.on_ack(ack_of(1), {0, 0});
    assert(s.due() == kNever && !s.peer_lost(7750, 0));
}

static void test_hot_swap() {
    Sender s = ready(3);
    numbers(s, 0);
    s.on_ack(ack_of(0, 0b10), {0, 1});  // holds 3
    s.keys_swapped();
    assert(numbers(s, 1) == (Numbers{1, 2}));  // no Resume, same numbers, and 3 stays held
    assert(s.due() == 251);
    s.on_ack(ack_of(3), {1, 0});
    assert(s.empty());

    // An unconfirmed Resume travels in the new session.
    s.session_ended();
    s.send({});
    assert(next(s, 10)->kind == Kind::resume);
    s.keys_swapped();
    assert(next(s, 11)->content == resume_of(kStream, 4) && !next(s, 11));
    s.on_ack(ack_of(3), {3, 0});
    assert(numbers(s, 12) == Numbers{4});
}

static void test_new_session() {
    Sender s = ready(5);
    numbers(s, 0);
    s.on_ack(ack_of(1, 0b11), {0, 1});  // holds 3 and 4
    s.session_ended();
    s.on_ack(ack_of(1), {0, 2});  // no Resume was sent yet
    assert(next(s, 1)->content == resume_of(kStream, 2) && !next(s, 1));
    s.on_ack(ack_of(0), {1, 0});  // impossible, 1 is gone
    assert(!next(s, 1));
    s.on_ack(ack_of(2), {1, 1});  // the ACK for 2 was lost, and nothing is held any more
    assert(numbers(s, 2) == (Numbers{3, 4, 5}));
}

static void test_close() {
    Sender s = ready(10);
    numbers(s, 0);
    s.on_ack(ack_of(3), {0, 1});
    assert(s.close() == 7 && s.empty() && s.close() == 0 && s.due() == kNever);
    s.send(Data{9});
    assert(s.needs_stream());
    s.start_stream(kOtherStream);
    assert(next(s, 1)->content == resume_of(kOtherStream, 1));
    s.on_ack(ack_of(8), {1, 0});
    assert(!next(s, 1));
    s.on_ack(ack_of(0), {1, 1});
    assert(next(s, 1)->content == (Data{1, 0, 0, 0, 9}));
}

static void test_numbers_run_out() {
    constexpr std::uint32_t last = 0xffffffff;
    Sender s(kPolicy);
    s.start_stream(kStream);
    SenderTest::skip_to(s, last - 1);
    for (std::uint8_t i = 0; i < 4; ++i) s.send(Data{i});
    assert(next(s, 0)->content == resume_of(kStream, last - 1));
    s.on_ack(ack_of(last - 2), {0, 0});
    assert(numbers(s, 0) == (Numbers{last - 1, last}));
    s.on_ack(ack_of(last - 1), {0, 1});
    assert(numbers(s, 1).empty() && !s.needs_stream());
    s.on_ack(ack_of(last), {0, 2});
    assert(s.needs_stream() && !s.empty() && !next(s, 2));
    s.start_stream(kOtherStream);
    assert(next(s, 2)->content == resume_of(kOtherStream, 1));
    s.on_ack(ack_of(last), {0, 3});  // still about the old stream
    assert(!next(s, 3));
    s.on_ack(ack_of(0), {0, 4});
    assert(next(s, 4)->content == (Data{1, 0, 0, 0, 2}) && next(s, 4)->content == (Data{2, 0, 0, 0, 3}));
    s.on_ack(ack_of(last), {0, 5});
    assert(!s.empty());

    Receiver r;
    assert(r.on_resume(resume_of(kStream, last - 1), {0, 0}));
    assert(r.on_reliable(reliable_of(last)) == Arrival::kept);
    assert(r.on_reliable(reliable_of(last - 1)) == Arrival::deliver && r.pop() && !r.pop());
    assert(r.on_reliable(reliable_of(last)) == Arrival::kept && r.on_reliable(reliable_of(1)) == Arrival::kept);
    assert(std::ranges::equal(r.ack(), ack_of(last)));
    assert(r.on_resume(resume_of(kOtherStream, 1), {0, 9}) && std::ranges::equal(r.ack(), ack_of(0)));
    // A late copy of the old Resume does not bring the old stream back.
    assert(r.on_resume(resume_of(kStream, last - 1), {0, 8}) && std::ranges::equal(r.ack(), ack_of(0)));
    assert(r.on_reliable(reliable_of(last)) == Arrival::dropped);
    assert(r.on_reliable(reliable_of(1)) == Arrival::deliver);
}

static void test_receiver() {
    Receiver r;
    assert(r.on_reliable(reliable_of(1)) == Arrival::dropped);  // no Resume yet
    assert(!r.on_resume(Data(11), {0, 0}) && !r.on_resume(Data(13), {0, 0}) && !r.on_resume(Data(12), {0, 0}));
    assert(r.on_resume(resume_of(kStream, 1), {0, 0}));
    assert(std::ranges::equal(r.ack(), Data(8)));

    assert(r.on_reliable(Data(3)) == Arrival::dropped && r.on_reliable(reliable_of(0)) == Arrival::dropped);
    assert(r.on_reliable(reliable_of(1, Data(1439))) == Arrival::dropped);
    assert(r.on_reliable(reliable_of(9)) == Arrival::dropped &&
           r.on_reliable(reliable_of(0xffffffff)) == Arrival::dropped);
    for (std::uint32_t n : {8u, 3u, 2u}) {
        assert(r.on_reliable(reliable_of(n, {static_cast<std::uint8_t>(n)})) == Arrival::kept && !r.pop());
    }
    assert(r.on_reliable(reliable_of(3, {99})) == Arrival::kept);  // the first copy stays
    assert(std::ranges::equal(r.ack(), Data{0, 0, 0, 0, 0b1000011, 0, 0, 0}));
    assert(r.on_resume(resume_of(kStream, 1), {0, 7}));  // changes nothing
    assert(std::ranges::equal(r.ack(), Data{0, 0, 0, 0, 0b1000011, 0, 0, 0}));

    assert(r.on_reliable(reliable_of(1)) == Arrival::deliver);
    assert(std::ranges::equal(r.ack(), ack_of(1, 0b100000 | 0b1)));  // 2 waits for pop, 3 and 8 are held
    assert(r.pop().bytes()[0] == 2 && r.pop().bytes()[0] == 3 && !r.pop());
    assert(std::ranges::equal(r.ack(), ack_of(3, 0b1000)));
    assert(r.on_reliable(reliable_of(1)) == Arrival::kept && !r.pop());

    // Known stream after a new session: the number stays, held messages go.
    r.session_ended();
    assert(r.on_reliable(reliable_of(4)) == Arrival::dropped);
    assert(r.on_resume(resume_of(kStream, 2), {1, 0}) && std::ranges::equal(r.ack(), ack_of(3)));
    // A new stream takes over at its first number.
    assert(r.on_reliable(reliable_of(5)) == Arrival::kept);
    assert(r.on_resume(resume_of(kOtherStream, 41), {1, 5}) && std::ranges::equal(r.ack(), ack_of(40)));
    assert(r.on_reliable(reliable_of(41)) == Arrival::deliver);
}

static void test_close_inside_delivery() {
    Receiver r;
    r.on_resume(resume_of(kStream, 1), {0, 0});
    r.on_reliable(reliable_of(2));
    r.on_reliable(reliable_of(3));
    assert(r.on_reliable(reliable_of(1)) == Arrival::deliver && r.pop());
    r.session_ended();  // the application closes while it handles 2
    assert(!r.pop());
    r.on_resume(resume_of(kStream, 1), {1, 0});
    assert(std::ranges::equal(r.ack(), ack_of(2)) && r.on_reliable(reliable_of(3)) == Arrival::deliver);
}

static void test_out_of_memory() {
    Sender s = ready(1);
    Receiver r;
    r.on_resume(resume_of(kStream, 1), {0, 0});
    out_of_memory = true;
    assert(s.send(Data{1}) == Status::no_memory && numbers(s, 0) == Numbers{1});
    assert(r.on_reliable(reliable_of(2)) == Arrival::dropped && std::ranges::equal(r.ack(), ack_of(0)));
    assert(r.on_reliable(reliable_of(1)) == Arrival::deliver);  // the expected message needs no memory
    Reassembly reassembly(200);
    assert(!reassembly.add({Type::reply, {}, 0, Data(100)}, 100, 0) && reassembly.poll(0) == kNever);
    out_of_memory = false;
    assert(r.on_reliable(reliable_of(2)) == Arrival::deliver);
}

// Two devices and a bad radio. Message i carries the number i, so the reference is just counting.
class Simulation {
public:
    static constexpr std::uint32_t kMessages = 200;

    explicit Simulation(unsigned seed)
        : rng_(seed), loss_(static_cast<std::uint32_t>(rng_() % 50)), restarts_(seed % 3 == 0) {
        if (seed % 4 == 0) {
            sender_.start_stream(random_stream());
            SenderTest::skip_to(sender_, 0xffffffffu - rng_() % 60);
        }
    }

    void run() {
        while (sent_ < kMessages || !sender_.empty()) {
            assert(now_ < 3'600'000);  // everything arrives in the end
            now_ += 1 + rng_() % 20;
            if (sent_ == kMessages) loss_ = std::min(loss_, 20u);
            for (auto n = rng_() % 4; n > 0 && sent_ < kMessages; --n) send();
            if (sent_ < kMessages) disturb();
            if (now_ >= switch_at_) finish_swap();
            transmit();
            receive();
        }
        assert(next_ == kMessages);
    }

    static inline int swaps = 0, sessions = 0, restarts = 0, closes = 0, lost = 0, streams = 0, repeated = 0;

private:
    struct Packet {
        std::uint64_t arrival;
        bool to_receiver;
        RecordPosition position;
        Kind kind;
        Data content;
    };
    struct Direction {
        std::uint64_t counter = 0;
        ReplayWindow window;
    };
    struct Session {
        std::uint32_t number;
        Direction forward, back;
    };

    Stream random_stream() {
        Stream s;
        for (auto& b : s) b = static_cast<std::uint8_t>(rng_());
        ++streams;
        return s;
    }

    void send() {
        Data message(4 + rng_() % 30);
        store_le32(std::span(message).first<4>(), sent_);
        if (sender_.send(message) == Status::ok) ++sent_;
    }

    void disturb() {
        const auto dice = rng_() % 400;
        if (dice < 4 && sessions_.size() == 1) {
            // One side switches first, the other a little later.
            sessions_.push_back({sessions_.back().number + 1, {}, {}});
            sender_switched_ = rng_() % 2 == 0;
            if (sender_switched_) sender_.keys_swapped();
            switch_at_ = now_ + rng_() % 200;
            ++swaps;
        } else if (dice < 6) {
            reconnect();
        } else if (dice == 6 && restarts_) {
            receiver_ = Receiver();
            restarted_ = true;
            reconnect();
            ++restarts;
        } else if (dice == 7) {
            const std::size_t unconfirmed = sender_.close();
            assert(unconfirmed == sent_ - confirmed_);
            std::fill(unknown_.begin() + confirmed_, unknown_.begin() + sent_, true);
            confirmed_ = sent_;
            skip_unknown();
            reconnect();
            ++closes;
        } else if (dice == 8 && rng_() % 4 == 0) {
            silent_until_ = now_ + rng_() % 12'000;
        }
    }

    void finish_swap() {
        if (!sender_switched_) sender_.keys_swapped();
        sender_switched_ = true;
        switch_at_ = kNever;
    }

    void reconnect() {
        const std::uint32_t number = sessions_.back().number + 1;
        sessions_.clear();
        sessions_.push_back({number, {}, {}});
        switch_at_ = kNever;
        sender_switched_ = true;
        sender_.session_ended();
        receiver_.session_ended();
        ++sessions;
    }

    void put(bool to_receiver, Session& session, Kind kind, Data content) {
        Direction& d = to_receiver ? session.forward : session.back;
        const Packet packet{0, to_receiver, {session.number, d.counter++}, kind, std::move(content)};
        for (int copies = rng_() % 10 == 0 ? 2 : 1; copies > 0; --copies) {
            if (now_ < silent_until_ || rng_() % 100 < loss_) continue;
            air_.push_back(packet);
            air_.back().arrival = now_ + rng_() % (rng_() % 10 == 0 ? 400 : 20);
        }
    }

    void transmit() {
        if (sender_.peer_lost(now_, heard_)) {
            reconnect();
            ++lost;
        }
        if (sender_.needs_stream()) sender_.start_stream(random_stream());
        while (const auto sent = next(sender_, now_)) {
            put(true, sender_switched_ ? sessions_.back() : sessions_.front(), sent->kind, sent->content);
        }
        if (switch_at_ == kNever && sessions_.size() == 2 && rng_() % 50 == 0) sessions_.erase(sessions_.begin());
    }

    void receive() {
        std::vector<Packet> arrived;
        std::erase_if(air_, [&](const Packet& p) {
            if (p.arrival > now_) return false;
            arrived.push_back(p);
            return true;
        });
        std::ranges::shuffle(arrived, rng_);
        for (const Packet& p : arrived) {
            const auto s = std::ranges::find(sessions_, p.position.session, &Session::number);
            if (s == sessions_.end()) continue;
            ReplayWindow& window = p.to_receiver ? s->forward.window : s->back.window;
            if (!window.fresh(p.position.counter)) continue;
            window.mark(p.position.counter);
            p.to_receiver ? to_receiver(p) : to_sender(p);
        }
    }

    void to_receiver(const Packet& p) {
        bool ack;
        if (p.kind == Kind::resume) {
            ack = receiver_.on_resume(p.content, p.position);
        } else {
            const Arrival arrival = receiver_.on_reliable(p.content);
            if (arrival == Arrival::deliver) deliver(Bytes(p.content).subspan(4));
            while (const Buffer held = receiver_.pop()) deliver(held.bytes());
            ack = arrival != Arrival::dropped;
        }
        const auto content = receiver_.ack();
        // The receiver may be the first or the last to switch.
        if (ack)
            put(false, sender_switched_ && switch_at_ != kNever ? sessions_.front() : sessions_.back(), Kind::ack,
                Data(content.begin(), content.end()));
    }

    void to_sender(const Packet& p) {
        heard_ = now_;
        sender_.on_ack(p.content, p.position);
        const std::uint32_t confirmed = sent_ - SenderTest::queued(sender_);
        assert(confirmed >= confirmed_ && confirmed <= next_);  // only delivered messages leave the queue
        confirmed_ = confirmed;
    }

    void deliver(Bytes message) {
        const std::uint32_t id = load_le32(message.first<4>());
        if (restarted_) {
            assert(id >= confirmed_ && id <= next_ && next_ - id <= 8);
            repeated += static_cast<int>(next_ - id);
            next_ = id;
            restarted_ = false;
        }
        assert(id == next_);
        ++next_;
        skip_unknown();
    }

    // Messages that were unconfirmed when the application closed may be missing.
    void skip_unknown() {
        while (next_ < sent_ && unknown_[next_]) ++next_;
    }

    std::mt19937 rng_;
    std::uint32_t loss_;
    bool restarts_;
    std::uint64_t now_ = 0, heard_ = 0;
    std::uint64_t silent_until_ = 0;  // the peer is out of reach
    std::uint64_t switch_at_ = kNever;
    bool sender_switched_ = true;
    std::uint32_t sent_ = 0, confirmed_ = 0;
    std::uint32_t next_ = 0;  // the message that has to be delivered next
    bool restarted_ = false;
    std::vector<bool> unknown_ = std::vector<bool>(kMessages);
    Sender sender_{kPolicy};
    Receiver receiver_;
    std::vector<Session> sessions_{Session{0, {}, {}}};
    std::vector<Packet> air_;
};

int main(int argc, char** argv) {
    const unsigned seeds = argc > 1 ? static_cast<unsigned>(std::atoi(argv[1])) : 300;
    test_first_message();
    test_queue_limits();
    test_window();
    test_bitmap();
    test_retry_times_and_lost_peer();
    test_hot_swap();
    test_new_session();
    test_close();
    test_numbers_run_out();
    test_receiver();
    test_close_inside_delivery();
    test_out_of_memory();
    for (unsigned seed = 0; seed < seeds; ++seed) Simulation(seed).run();
    using S = Simulation;
    std::printf("swaps %d, sessions %d, restarts %d, closes %d, lost %d, streams %d, repeated %d\n", S::swaps,
                S::sessions, S::restarts, S::closes, S::lost, S::streams, S::repeated);
    assert(S::swaps && S::sessions && S::restarts && S::closes && S::lost && S::streams > 0 && S::repeated);
}
