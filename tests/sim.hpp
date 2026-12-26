// A simulated radio with several nodes. The clock and all randomness come from the simulation, so a seed repeats a run.
// It also plays the observer who hears every frame, and checks what has to hold in every run.
#pragma once

#undef NDEBUG
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "bytes.hpp"
#include "crypto.hpp"
#include "node.hpp"
#include "wire.hpp"

namespace nowseal::sim {

using Data = std::vector<std::uint8_t>;
using Time = std::uint64_t;
using Id = std::size_t;  // position of a device

inline constexpr Time kSecond = 1000;
inline constexpr Time kLatency = 2;
inline constexpr Timing kTiming{};
// 300 ms, 600 ms and so on: the time from the first sending until the last repeat has got no answer.
inline constexpr Time kRetries = Time{kTiming.retry} * ((2u << kTiming.retries) - 1);
// The same for a reliable message.
inline constexpr Time kResends = Time{kTiming.resend} * ((2u << kTiming.resends) - 1);
inline constexpr Time kAttempt = 2 * kRetries + kTiming.pending;
// After the faults stop, the worst case is a side that still trusts a dead session while the other one has just failed
// for the last time: a swap that is settled, a silent peer that is noticed, the longest pause and two attempts.
inline constexpr Time kRecovery =
    kAttempt + kTiming.ping + kRetries + kTiming.reconnect_max + 2 * kAttempt + Time{kTiming.hold};

inline std::string g_scenario;
inline std::function<void()> g_explain;

[[noreturn]] inline void failed(const char* what, const char* file, int line) {
    if (g_explain) g_explain();
    std::fprintf(stderr, "%s:%d: failed: %s\n  in: %s\n", file, line, what, g_scenario.c_str());
    std::fflush(stderr);
    std::abort();
}
#define CHECK(condition) ((condition) ? void() : ::nowseal::sim::failed(#condition, __FILE__, __LINE__))

[[gnu::format(printf, 1, 2)]] inline std::string format(const char* pattern, ...) {
    std::array<char, 256> out;
    va_list arguments;
    va_start(arguments, pattern);
    std::vsnprintf(out.data(), out.size(), pattern, arguments);
    va_end(arguments);
    return out.data();
}

inline const char* name(Event event) {
    constexpr std::array kNames{"connected", "connect_failed", "disconnected", "closed", "keys_swapped", "swap_failed"};
    return kNames[static_cast<std::size_t>(event)];
}

class Random {
public:
    explicit Random(std::uint64_t seed) : engine_(seed) {}
    std::uint64_t below(std::uint64_t limit) { return engine_() % limit; }
    bool chance(double p) { return static_cast<double>(engine_() >> 11) * 0x1p-53 < p; }
    void fill(MutBytes out) {
        for (auto& byte : out) byte = static_cast<std::uint8_t>(engine_());
    }

private:
    std::mt19937_64 engine_;
};

struct Frame {
    Id from, to;
    Time at;
    Data data;
};

inline Type type_of(const Frame& f) { return static_cast<Type>(f.data[0]); }
inline Sid sid_of(const Frame& f) { return {f.data[1], f.data[2], f.data[3], f.data[4]}; }

struct Faults {
    double loss = 0, repeat = 0, corrupt = 0;
    double hold = 0;     // for up to 20 seconds
    Time delay = 0;      // up to this much for every frame, so frames overtake each other
    Time late_poll = 0;  // a busy device calls poll() up to this much later
};

class Sim;

class Device final : public Host {
public:
    struct Seen {
        Time at;
        Id peer;
        Event event;
    };
    struct Got {
        Time at;
        Id peer;
        Data data;
    };

    Device(Sim& sim, Id id) : sim_(sim), id_(id) {}

    void transmit(const Mac& to, Bytes message) override;
    void entropy(MutBytes out) override;
    void on_message(const Mac& from, Bytes data) override;
    void on_event(const Mac& peer, Event event) override;

    std::size_t count(Id peer, Event event, Time since = 0) const {
        return static_cast<std::size_t>(std::ranges::count_if(
            events, [&](const Seen& s) { return s.peer == peer && s.event == event && s.at >= since; }));
    }

    Config config{.suite = {}, .accepted_sessions = 1 << static_cast<int>(Strength::k768), .timing = {}};
    Secrets secrets;
    Hash hash;
    std::vector<PeerEntry> peers;  // all devices unless a test changes it before the start
    std::unique_ptr<Node> node;    // none while the device is off, or if the test plays it
    Time boot = 0;
    Time wake = kNever;

    std::vector<Seen> events;
    std::vector<Got> messages;
    std::function<void(Id from)> message_hook;
    std::function<void(Id peer, Event event)> event_hook;

private:
    Sim& sim_;
    Id id_;
};

class Sim {
public:
    explicit Sim(std::uint64_t seed = 1) : random(seed) {
        assert(crypto_init());
        g_explain = [this] { explain(); };
    }
    ~Sim() { g_explain = nullptr; }
    Sim(const Sim&) = delete;
    Sim& operator=(const Sim&) = delete;

    // Setting up.

    Device& add(Suite suite = {}, std::uint8_t sessions = 0) {
        const Id id = devices_.size();
        devices_.push_back(std::make_unique<Device>(*this, id));
        Device& d = *devices_.back();
        d.config.suite = suite;
        d.config.accepted_sessions =
            sessions ? sessions : static_cast<std::uint8_t>(1 << static_cast<int>(suite.session));
        std::array<std::uint8_t, 48> entropy;
        random.fill(entropy);
        d.secrets = make_secrets(entropy);
        d.hash = sha256({identity_key(id).first});
        return d;
    }

    // Writes the same list to every device, as when flashing, and starts them all.
    void start() {
        for (auto& d : devices_) {
            if (d->peers.empty()) d->peers = list();
        }
        for (Id i = 0; i < devices_.size(); ++i) power_on(i);
    }

    std::vector<PeerEntry> list() const {
        std::vector<PeerEntry> all;
        for (Id i = 0; i < devices_.size(); ++i) all.push_back({mac(i), devices_[i]->hash});
        return all;
    }

    std::pair<Data, Data> identity_key(Id id) const {
        const Strength s = devices_[id]->config.suite.identity;
        Data ek(kem::ek_size(s)), dk(kem::dk_size(s));
        assert(kem::keygen(s, devices_[id]->secrets.seed, ek, dk));
        return {ek, dk};
    }

    static Mac mac(Id id) { return {0x02, 0, 0, 0, 0, static_cast<std::uint8_t>(id + 1)}; }
    Device& operator[](Id id) { return *devices_[id]; }
    std::size_t size() const { return devices_.size(); }
    Id lower(Id a, Id b) const { return devices_[a]->hash < devices_[b]->hash ? a : b; }

    // The buttons of a device. Everything goes through here, so that the checks know about it.

    void power_on(Id id) {
        Device& d = *devices_[id];
        power_off(id);
        d.boot = now;
        // The node must not keep a reference to its arguments.
        d.node = Node::create(Config(d.config), Secrets(d.secrets), std::vector(d.peers), d, local(d));
        CHECK(d.node != nullptr);
        CHECK(d.node->identity() == d.hash);
        d.wake = now;
        note("%c starts", letter(id));
    }

    void power_off(Id id) {
        Device& d = *devices_[id];
        if (!d.node) return;
        CHECK(!busy_);
        d.node = nullptr;
        d.wake = kNever;
        for (Id peer = 0; peer < size(); ++peer) {
            view(id, peer) = {};
            flow(id, peer).new_stream();
            flow(peer, id).receiver_forgot = true;
        }
        note("%c stops", letter(id));
    }

    Status connect(Id from, Id to) {
        note("%c calls connect(%c)", letter(from), letter(to));
        return call(from, [&](Node& node, Time t) { return node.connect(mac(to), t); });
    }

    Status swap(Id from, Id to) {
        const Status status = call(from, [&](Node& node, Time t) { return node.swap(mac(to), t); });
        note("%c calls swap(%c): %d", letter(from), letter(to), static_cast<int>(status));
        return status;
    }

    Status send_raw(Id from, Id to, Bytes data, Mode mode) {
        return call(from, [&](Node& node, Time t) { return node.send(mac(to), data, mode, t); });
    }

    // Sends a message that the receiver's checks can recognise.
    Status send(Id from, Id to, Mode mode, std::size_t size = 40) {
        CHECK(size >= kLabelSize);
        const std::size_t number = sent_.size();
        sent_.push_back({from, to, mode, Data(size)});
        Data& data = sent_.back().data;
        random.fill(data);
        std::ranges::copy(kSecret, data.begin());
        store_le64(std::span(data).subspan<8, 8>(), number);

        const bool open = view(from, to).open;
        const Data copy = data;  // a callback may send too, which moves the messages
        const Status status = send_raw(from, to, copy, mode);
        note("%c sends %s %zu: %d", letter(from), mode == Mode::reliable ? "reliable" : "datagram", number,
             static_cast<int>(status));
        Flow& f = flow(from, to);
        if (mode == Mode::datagram) {
            CHECK(status == Status::ok || (status == Status::not_connected && !open));
        } else if (status == Status::ok) {
            CHECK(f.waiting() < 32);
            sent_[number].stream = f.stream;
            sent_[number].index = f.accepted++;
            f.bytes += size;
        } else {
            CHECK(status == Status::queue_full);
            CHECK(f.waiting() + 8 >= 32 || f.bytes + size > 16 * 1024);
        }
        if (status == Status::ok) ++accepted[mode == Mode::reliable];
        return status;
    }

    Status close(Id from, Id to, std::size_t* unconfirmed = nullptr) {
        note("%c calls close(%c)", letter(from), letter(to));
        const std::size_t waiting = flow(from, to).waiting();
        std::size_t count = 0;
        const Status status = call(from, [&](Node& node, Time t) { return node.close(mac(to), t, count); });
        CHECK(status == Status::ok || status == Status::not_connected);
        CHECK(count >= waiting && count <= waiting + 8);
        if (unconfirmed) *unconfirmed = count;
        flow(from, to).new_stream();
        view(from, to).open = false;
        view(from, to).attempting = false;
        return status;
    }

    bool open(Id from, Id to) { return view(from, to).open; }
    bool both_open(Id a, Id b) { return open(a, b) && open(b, a); }
    // Every reliable message accepted since the last restart or close of the sender has arrived.
    bool all_delivered(Id from, Id to) { return flow(from, to).waiting() == 0; }
    std::size_t undelivered(Id from, Id to) { return flow(from, to).waiting(); }

    // The radio.

    void inject(Id from, Id to, Data data, Time delay = 0) {
        note("   replayed or forged:");
        note_frame({from, to, now, data});
        queue_.emplace(now + delay, Frame{from, to, now, std::move(data)});
    }

    // Sees every frame that a node sends. Returns false to lose it.
    std::function<bool(const Frame&)> tap;
    std::function<void()> after_step;  // after each frame that arrives, outside of any node
    std::vector<Frame> air;            // everything that nodes have sent
    std::size_t arrived = 0;
    Faults faults;

    // Running.

    bool step(Time end) {
        Id next = size();
        Time at = kNever;
        for (Id i = 0; i < size(); ++i) {
            if (devices_[i]->wake < at) {
                at = devices_[i]->wake;
                next = i;
            }
        }
        const bool frame = !queue_.empty() && queue_.begin()->first <= at;
        if (frame) at = queue_.begin()->first;
        if (at > end || at == kNever) {
            now = std::max(now, end);
            return false;
        }
        now = std::max(now, at);
        if (!frame) {
            poll(next);
            return true;
        }
        const Frame f = std::move(queue_.extract(queue_.begin()).mapped());
        arrive(f);
        ++arrived;
        if (after_step) after_step();
        return true;
    }

    void run(Time duration) {
        const Time end = now + duration;
        while (step(end)) {
        }
    }

    template <typename Done>
    bool run_until(Time duration, Done done) {
        const Time end = now + duration;
        while (!done()) {
            if (!step(end)) return done();
        }
        return true;
    }

    // Lets everything arrive that is still on its way, and stops the faults.
    void calm_down() {
        faults = {};
        tap = nullptr;
        if (!queue_.empty()) run(queue_.rbegin()->first - now);
    }

    void open_session(Id from, Id to) {
        CHECK(connect(from, to) == Status::ok);
        CHECK(run_until(kAttempt, [&] { return both_open(from, to); }));
        run(kLatency * 4);
    }

    Time now = 0;
    Random random;
    std::array<std::size_t, 2> accepted{}, delivered{};  // datagrams and reliable messages

private:
    friend class Device;

    static constexpr std::array<std::uint8_t, 8> kSecret{'P', 'l', 'a', 'i', 'n', 't', 'x', 't'};
    static constexpr std::size_t kLabelSize = 16;

    struct Sent {
        Id from, to;
        Mode mode;
        Data data;
        std::size_t stream = 0, index = 0;
        bool delivered = false;
    };

    // Reliable messages from one device to another. The sender starts a new stream when it restarts or closes.
    struct Flow {
        std::size_t stream = 0, accepted = 0, bytes = 0;
        std::size_t arriving_stream = 0, next = 0, seen = 0;
        bool receiver_forgot = false;

        std::size_t waiting() const { return accepted - (arriving_stream == stream ? seen : 0); }
        void new_stream() {
            ++stream;
            accepted = bytes = 0;
        }
        void arrived(const Sent& m) {
            CHECK(m.stream >= arriving_stream);
            if (m.stream > arriving_stream) {
                arriving_stream = m.stream;
                next = seen = 0;
            } else if (receiver_forgot) {
                CHECK(m.index <= seen && m.index + 8 >= seen);
                next = m.index;
            }
            receiver_forgot = false;
            CHECK(m.index == next);
            ++next;
            seen = std::max(seen, next);
        }
    };

    struct Repeated {
        Data content;
        std::size_t count;
        Time last;
        std::set<Data> cookies;
    };

    // What one device has shown to its application and on the air about one peer since it started.
    struct View {
        bool open = false;
        bool attempting = false;  // has sent a Key request
        bool answered = false;    // has sent a Reply
        std::map<Data, Repeated> handshake;
        std::map<Sid, std::uint64_t> counters;  // the next allowed one
        std::set<Sid> retired;
        bool new_session = false;  // the next record shows its sid
    };

    static char letter(Id id) { return static_cast<char>('A' + id); }
    static Id id_of(const Mac& mac) { return Id{mac[5]} - 1; }
    Time local(const Device& d) const { return now - d.boot; }
    View& view(Id from, Id to) { return views_[{from, to}]; }
    Flow& flow(Id from, Id to) { return flows_[{from, to}]; }

    template <typename F>
    Status call(Id id, F f) {
        Device& d = *devices_[id];
        CHECK(d.node != nullptr);
        ++busy_;
        const Status status = f(*d.node, local(d));
        --busy_;
        d.wake = now;
        return status;
    }

    void poll(Id id) {
        Device& d = *devices_[id];
        for (int round = 0;; ++round) {
            const std::size_t work_before = work_;
            ++busy_;
            const Time next = d.node->poll(local(d));
            --busy_;
            if (next > local(d)) {
                d.wake = next == kNever ? kNever : next + d.boot;
                if (d.wake != kNever && faults.late_poll) d.wake += random.below(faults.late_poll);
                return;
            }
            CHECK(work_ > work_before);
            CHECK(round < 1000);
        }
    }

    void arrive(const Frame& f) {
        Device& d = *devices_[f.to];
        if (!d.node) return;
        ++busy_;
        d.node->receive(mac(f.from), f.data, local(d));
        --busy_;
        d.wake = now;
    }

    void transmitted(Id from, Id to, Bytes message) {
        ++work_;
        CHECK(to < size() && to != from);
        CHECK(message.size() > kPieceHeaderSize && message.size() <= kMaxFrame);
        CHECK(std::ranges::search(message, kSecret).empty());
        Frame f{from, to, now, Data(message.begin(), message.end())};
        note_frame(f);
        if (type_of(f) == Type::record) {
            check_record(f);
        } else {
            check_handshake(f);
        }
        air.push_back(f);
        if (tap && !tap(f)) return;
        if (random.chance(faults.loss)) return;
        const int copies = random.chance(faults.repeat) ? 2 : 1;
        for (int i = 0; i < copies; ++i) {
            Frame copy = f;
            if (random.chance(faults.corrupt)) corrupt(copy.data);
            Time delay = kLatency + (faults.delay ? random.below(faults.delay) : 0);
            if (random.chance(faults.hold)) delay += random.below(20'000);
            queue_.emplace(now + delay, std::move(copy));
        }
    }

    void corrupt(Data& data) {
        if (random.chance(0.2)) {
            data.resize(1 + random.below(data.size()));
        } else {
            data[random.below(data.size())] ^= static_cast<std::uint8_t>(1u << random.below(8));
        }
    }

    void check_record(const Frame& f) {
        CHECK(f.data.size() >= 30);
        View& v = view(f.from, f.to);
        const Sid sid = sid_of(f);
        const std::uint64_t counter = load_le64(std::span(f.data).subspan<5, 8>());
        std::uint64_t& next = v.counters[sid];
        CHECK(counter >= next);
        next = counter + 1;

        // Once the application knows about the new session, the old ones send nothing.
        if (v.new_session) {
            v.new_session = false;
            for (const auto& [other, unused] : v.counters) {
                if (other != sid) v.retired.insert(other);
            }
        }
        CHECK(!v.retired.contains(sid));
    }

    void check_handshake(const Frame& f) {
        const Type type = type_of(f);
        CHECK(type >= Type::key_request && type <= Type::reply);
        View& v = view(f.from, f.to);
        const bool from_initiator = type == Type::key_request || type == Type::hello;
        if (from_initiator) CHECK(!v.open);
        if (type == Type::key_request) v.attempting = true;
        if (type == Type::reply) v.answered = true;

        // A repeated message is the same, except for the cookie, and every repeat has a limit.
        Data content(f.data.begin() + kPieceHeaderSize, f.data.end());
        const bool first_part = f.data[5] == 0;
        if (first_part && type == Type::key_reply) std::fill_n(content.begin(), kCookieSize, std::uint8_t{0});
        Data cookie;
        if (first_part && type == Type::hello) {
            cookie.assign(content.begin() + 1, content.begin() + 1 + kCookieSize);
            std::fill_n(content.begin() + 1, kCookieSize, std::uint8_t{0});
        }
        const Data key(f.data.begin(), f.data.begin() + kPieceHeaderSize);
        const auto [found, is_new] = v.handshake.try_emplace(key, Repeated{content, 1, now, {}});
        Repeated& r = found->second;
        r.cookies.insert(cookie);
        if (is_new) return;
        CHECK(r.content == content);
        if (type == Type::key_request) {
            // Each repeat of the Hello comes with one more Key request.
            Data hello = first_key(key);
            hello[0] = static_cast<std::uint8_t>(Type::hello);
            const bool hello_sent = v.handshake.contains(hello);
            CHECK(r.count <= kTiming.retries * (hello_sent ? 2 : 1));
            CHECK(now - r.last >= Time{kTiming.retry} << (hello_sent ? 0 : r.count - 1));
        }
        if (type == Type::hello) {
            // A new cookie may send the Hello once more. All parts are the same Hello, so any part may count for it.
            const std::size_t cookies = v.handshake.at(first_key(key)).cookies.size();
            CHECK(r.count <= kTiming.retries + std::min<std::size_t>(cookies - 1, 4));
        }
        if (type == Type::reply) CHECK(now - r.last >= 200 && r.count < 50);
        ++r.count;
        r.last = now;
    }

    static Data first_key(Data key) {
        key[5] = 0;
        return key;
    }

    void received(Id id, Id from, Bytes data) {
        ++work_;
        CHECK(from < size() && from != id);
        CHECK(view(id, from).open);
        devices_[id]->messages.push_back({now, from, Data(data.begin(), data.end())});
        if (data.size() < kLabelSize || !std::ranges::equal(data.first(kSecret.size()), kSecret)) return;
        const std::uint64_t number = load_le64(data.subspan<8, 8>());
        CHECK(number < sent_.size());
        Sent& m = sent_[number];
        note("%c gets %s %zu", letter(id), m.mode == Mode::reliable ? "reliable" : "datagram", std::size_t{number});
        CHECK(m.from == from && m.to == id && std::ranges::equal(m.data, data));
        if (m.mode == Mode::datagram) {
            CHECK(!m.delivered);
        } else {
            flow(from, id).arrived(m);
        }
        if (!m.delivered) ++delivered[m.mode == Mode::reliable];
        m.delivered = true;
    }

    void event(Id id, Id peer, Event e) {
        ++work_;
        CHECK(peer < size() && peer != id);
        note("%c event %s %c", letter(id), name(e), letter(peer));
        devices_[id]->events.push_back({now, peer, e});
        View& v = view(id, peer);
        switch (e) {
            case Event::connected:
                CHECK(v.attempting || v.answered);
                v.open = v.new_session = true;
                v.attempting = v.answered = false;
                break;
            case Event::connect_failed:
                CHECK(!v.open && v.attempting);
                v.attempting = false;
                break;
            case Event::disconnected:
                CHECK(v.open);
                v.open = false;
                break;
            case Event::closed:
                CHECK(v.open || v.attempting || v.answered);
                v.open = false;
                break;
            case Event::keys_swapped:
                CHECK(v.open);
                v.new_session = true;
                break;
            case Event::swap_failed:
                CHECK(v.open);
                break;
        }
    }

    [[gnu::format(printf, 2, 3)]] void note(const char* pattern, ...) {
        std::array<char, 160> out;
        va_list arguments;
        va_start(arguments, pattern);
        std::vsnprintf(out.data(), out.size(), pattern, arguments);
        va_end(arguments);
        history_.push_back(format("%9.3f  ", static_cast<double>(now) / 1000) + out.data());
        if (history_.size() > 150) history_.pop_front();
    }

    void note_frame(const Frame& f) {
        constexpr std::array kNames{"?", "key request", "key reply", "hello", "reply", "record"};
        if (f.data.size() < 6) return note("   %c>%c %zu bytes", letter(f.from), letter(f.to), f.data.size());
        note("   %c>%c %s %02x%02x %s %u, %zu bytes", letter(f.from), letter(f.to),
             kNames[f.data[0] < kNames.size() ? f.data[0] : 0], f.data[1], f.data[2],
             f.data[0] == 5 ? "counter" : "part", f.data[5], f.data.size());
    }

    void explain() const {
        for (const std::string& line : history_) std::fprintf(stderr, "%s\n", line.c_str());
    }

    std::vector<std::unique_ptr<Device>> devices_;
    std::multimap<Time, Frame> queue_;
    std::vector<Sent> sent_;
    std::map<std::pair<Id, Id>, View> views_;
    std::map<std::pair<Id, Id>, Flow> flows_;
    std::deque<std::string> history_;
    std::size_t work_ = 0;  // frames, messages and events of all nodes
    int busy_ = 0;          // inside a node
};

inline void Device::transmit(const Mac& to, Bytes message) { sim_.transmitted(id_, Sim::id_of(to), message); }
inline void Device::entropy(MutBytes out) { sim_.random.fill(out); }
inline void Device::on_message(const Mac& from, Bytes data) {
    sim_.received(id_, Sim::id_of(from), data);
    if (message_hook) message_hook(Sim::id_of(from));
}
inline void Device::on_event(const Mac& peer, Event event) {
    sim_.event(id_, Sim::id_of(peer), event);
    if (event_hook) event_hook(Sim::id_of(peer), event);
}

// The initiator, written out from the specification, for messages that a node would never send. Without the secret
// identity key it can do what anyone on the channel can: everything up to the Hello.
class HandMade {
public:
    HandMade(Sim& sim, Suite suite, Data ek_a, Data ek_b)
        : sim_(sim), suite_(suite), ek_a_(std::move(ek_a)), ek_b_(std::move(ek_b)) {
        sim_.random.fill(sid);
    }

    Data key_request() const {
        Data message{encode_suite(suite_)};
        message.insert(message.end(), ek_a_.begin(), ek_a_.end());
        return message;
    }

    bool read_key_reply(Bytes message) {
        if (message.size() != kCookieSize + ek_b_.size()) return false;
        std::ranges::copy(message.first(kCookieSize), cookie.begin());
        return std::ranges::equal(message.subspan(kCookieSize), ek_b_);
    }

    // The first call makes the keys. Later ones give the same message with the cookie that is there now.
    Data hello() {
        if (ct_b_.empty()) {
            start_transcript();
            ct_b_.resize(kem::ct_size(suite_.identity));
            Key coins, secret;
            sim_.random.fill(coins);
            CHECK(kem::enc(suite_.identity, ek_b_, coins, ct_b_, secret));
            mix(ct_b_);
            Key k0;
            kdf(ck_, k0, secret);

            Data seed(kem::kSeedSize), plain(kem::ek_size(suite_.session));
            sim_.random.fill(seed);
            dk_e_.resize(kem::dk_size(suite_.session));
            CHECK(kem::keygen(suite_.session, seed, plain, dk_e_));
            sim_.random.fill(x_a_);
            std::array<std::uint8_t, 32> point;
            x25519_public(x_a_, point);
            plain.insert(plain.end(), point.begin(), point.end());
            if (spoil) spoil(plain);
            c1_.resize(plain.size() + kTagSize);
            seal(k0, 0, h_, plain, c1_);
            mix(c1_);
        }
        Data message{encode_suite(suite_)};
        for (const Bytes part : {Bytes(cookie), Bytes(ct_b_), Bytes(c1_)}) {
            message.insert(message.end(), part.begin(), part.end());
        }
        return message;
    }

    // Gives the traffic keys, if the Reply is right and the secret key belongs to the identity.
    bool read_reply(Bytes message, Bytes dk_a) {
        const std::size_t ct_e = kem::ct_size(suite_.session), ct_a = kem::ct_size(suite_.identity);
        if (message.size() != ct_e + 32 + ct_a + kTagSize) return false;
        Key secret, unused, k1;
        CHECK(kem::dec(suite_.session, dk_e_, message.first(ct_e), secret));
        mix(message.first(ct_e));
        kdf(ck_, unused, secret);
        mix(message.subspan(ct_e, 32));
        CHECK(x25519(x_a_, message.subspan(ct_e).first<32>(), secret));
        kdf(ck_, k1, secret);
        Data plain(ct_a);
        if (!nowseal::open(k1, 0, h_, message.subspan(ct_e + 32), plain)) return false;
        CHECK(kem::dec(suite_.identity, dk_a, plain, secret));
        send_key_ = ck_;
        kdf(send_key_, receive_key_, secret);
        return true;
    }

    Data record(Kind kind, Bytes content = {}) { return record(static_cast<std::uint8_t>(kind), content); }
    Data record(std::uint8_t kind, Bytes content) {
        Data plain{kind};
        plain.insert(plain.end(), content.begin(), content.end());
        Data out(kRecordHeaderSize + plain.size() + kTagSize);
        write_record_header(sid, counter, std::span(out).first<kRecordHeaderSize>());
        const std::span all(out);
        seal(send_key_, counter, all.first(kRecordHeaderSize), plain, all.subspan(kRecordHeaderSize));
        ++counter;
        return out;
    }

    // Kind byte and content, or nothing if the frame does not belong to this session.
    std::optional<Data> open(Bytes frame) const {
        const auto r = parse_record(frame);
        if (!r || r->sid != sid) return std::nullopt;
        Data plain(r->sealed.size() - kTagSize);
        if (!nowseal::open(receive_key_, r->counter, r->header, r->sealed, plain)) return std::nullopt;
        return plain;
    }

    const Key& receive_key() const { return receive_key_; }

    Sid sid;
    std::array<std::uint8_t, kCookieSize> cookie{};
    std::uint64_t counter = 0;
    std::function<void(Data& ek_and_point)> spoil;  // changes what the Hello seals

private:
    void start_transcript() {
        const auto bits = [](Strength s) { return 256 * (static_cast<int>(s) + 1); };
        const std::string label = format("nowseal_pqKK_X25519_ID-MLKEM%d_SE-MLKEM%d_ChaChaPoly_SHA256",
                                         bits(suite_.identity), bits(suite_.session));
        h_ = sha256({Data(label.begin(), label.end())});
        std::ranges::copy(h_, ck_.begin());
        mix(std::array<std::uint8_t, 1>{1});
        mix(std::array{encode_suite(suite_)});
        mix(sid);
        mix(ek_a_);
        mix(ek_b_);
    }
    void mix(Bytes data) { h_ = sha256({h_, data}); }

    Sim& sim_;
    Suite suite_;
    Data ek_a_, ek_b_, ct_b_, c1_, dk_e_;
    Key ck_, x_a_, send_key_, receive_key_;
    Hash h_{};
};

inline std::vector<Data> pieces(Type type, const Sid& sid, Bytes message) {
    std::vector<Data> out;
    for (std::size_t part = 0; part < part_count(message.size()); ++part) {
        Data piece(kPieceHeaderSize + kPieceSize);
        piece.resize(write_piece(type, sid, message, part, piece));
        out.push_back(std::move(piece));
    }
    return out;
}

// Puts the first copy of a message back together from frames that arrived in order.
inline Data join(const std::vector<Data>& frames, Type type, const Sid& sid) {
    Data message;
    std::uint8_t next = 0;
    for (const Data& f : frames) {
        const auto piece = parse_piece(f);
        if (!piece || piece->type != type || piece->sid != sid || piece->part != next) continue;
        message.insert(message.end(), piece->data.begin(), piece->data.end());
        ++next;
    }
    return message;
}

// A device whose part is played by the test, against one node.
struct Played {
    Sim& s;
    Id me, node;
    std::pair<Data, Data> key = s.identity_key(me);
    HandMade hand{s, s[me].config.suite, key.first, s.identity_key(node).first};
    std::size_t heard = s.air.size();

    // What the node has sent to this device since the last call.
    std::vector<Data> take() {
        std::vector<Data> out;
        for (; heard < s.air.size(); ++heard) {
            if (s.air[heard].from == node && s.air[heard].to == me) out.push_back(s.air[heard].data);
        }
        return out;
    }
    std::vector<Data> ask(const std::vector<Data>& sent, Time wait = 10) {
        take();
        for (const Data& f : sent) s.inject(me, node, f);
        s.run(wait);
        return take();
    }
    std::vector<Data> ask(const Data& sent, Time wait = 10) { return ask(std::vector<Data>{sent}, wait); }

    bool get_cookie() {
        return hand.read_key_reply(
            join(ask(pieces(Type::key_request, hand.sid, hand.key_request())), Type::key_reply, hand.sid));
    }
    std::vector<Data> say_hello(Time wait = 10) { return ask(pieces(Type::hello, hand.sid, hand.hello()), wait); }
    bool read_reply(const std::vector<Data>& frames) {
        return hand.read_reply(join(frames, Type::reply, hand.sid), key.second);
    }
    bool shake_hands() { return get_cookie() && read_reply(say_hello()); }

    // Sends a record and returns what the node answers in the same session.
    std::vector<Data> tell(std::uint8_t kind, Bytes content = {}) { return read(ask(hand.record(kind, content))); }
    std::vector<Data> tell(Kind kind, Bytes content = {}) { return tell(static_cast<std::uint8_t>(kind), content); }
    std::vector<Data> read(const std::vector<Data>& frames) const {
        std::vector<Data> out;
        for (const Data& f : frames) {
            if (auto plain = hand.open(f)) out.push_back(std::move(*plain));
        }
        return out;
    }
};

}  // namespace nowseal::sim
