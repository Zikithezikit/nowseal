// Two or three nodes on a link that loses nothing, unless a test asks for it.
#undef NDEBUG
#include <algorithm>
#include <cassert>
#include <deque>
#include <functional>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "handshake.hpp"
#include "node.hpp"
#include "wire.hpp"

using namespace nowseal;
using Data = std::vector<std::uint8_t>;

static constexpr std::uint8_t kAllSets = 1 << 1 | 1 << 2 | 1 << 3;
static constexpr std::uint8_t kSuites[] = {0x11, 0x12, 0x13, 0x21, 0x22, 0x23, 0x31, 0x32, 0x33};

struct Frame {
    Mac from, to;
    Data bytes;
    Type type() const { return static_cast<Type>(bytes[0]); }
};

class Net;

struct Device final : Host {
    Device(Net& n, std::uint8_t number) : net(n), mac{2, 0, 0, 0, 0, number}, rng(number) {
        std::array<std::uint8_t, 48> hardware;
        entropy(hardware);
        secrets = make_secrets(hardware);
    }

    void transmit(const Mac& to, Bytes message) override;
    void entropy(MutBytes out) override {
        ++entropy_calls;
        for (auto& b : out) b = static_cast<std::uint8_t>(rng());
    }
    void on_message(const Mac& from, Bytes data) override {
        messages.emplace_back(data.begin(), data.end());
        if (when_message) when_message(from);
    }
    void on_event(const Mac& peer, Event event) override {
        events.push_back(event);
        if (when_event) when_event(peer, event);
    }
    void on_drop(const Mac&, Drop reason) override { drops.push_back(reason); }
    std::size_t count(Event event) const { return static_cast<std::size_t>(std::ranges::count(events, event)); }

    Net& net;
    Mac mac;
    std::mt19937 rng;
    int entropy_calls = 0;
    Secrets secrets;
    Config config{{}, kAllSets, {}};
    std::unique_ptr<Node> node;
    std::vector<Data> messages;
    std::vector<Event> events;
    std::vector<Drop> drops;
    std::function<void(const Mac&)> when_message;
    std::function<void(const Mac&, Event)> when_event;
};

class Net {
public:
    explicit Net(std::size_t devices, Suite suite = {}) {
        for (std::size_t i = 0; i < devices; ++i) {
            all.push_back(std::make_unique<Device>(*this, static_cast<std::uint8_t>(i + 1)));
            all.back()->config.suite = suite;
        }
        for (auto& d : all) {
            const auto alone = Node::create(d->config, d->secrets, {}, *d, now);
            assert(alone && alone->peer_count() == 0);
            list.push_back({d->mac, alone->identity()});
        }
        for (auto& d : all) boot(*d);
    }

    Device& operator[](std::size_t i) { return *all[i]; }

    void boot(Device& d) {
        d.node = Node::create(Config(d.config), Secrets(d.secrets), list, d, now);
        assert(d.node && d.node->peer_count() == all.size() - 1);
    }

    void deliver(const Frame& frame) {
        for (auto& d : all) {
            if (d->mac == frame.to && d->node) d->node->receive(frame.from, frame.bytes, now);
        }
    }

    // Delivers every frame at once and lets time jump to the next timer.
    void run(std::uint64_t ms) {
        const std::uint64_t end = now + ms;
        for (int rounds = 0;; ++rounds) {
            assert(rounds < 100'000);
            std::uint64_t next = kNever;
            for (auto& d : all) {
                if (d->node) next = std::min(next, d->node->poll(now));
            }
            if (!queue.empty()) {
                Frame frame = std::move(queue.front());
                queue.pop_front();
                if (!filter || filter(frame)) deliver(frame);
            } else if (next > now) {
                if (next > end) break;
                now = next;
            }
        }
        now = end;
    }

    Status connect(Device& from, Device& to) { return from.node->connect(to.mac, now); }
    Status send(Device& from, Device& to, const std::string& text, Mode mode) {
        return from.node->send(to.mac, Data(text.begin(), text.end()), mode, now);
    }
    std::size_t close(Device& from, Device& to) {
        std::size_t unconfirmed = 0;
        assert(from.node->close(to.mac, now, unconfirmed) == Status::ok);
        return unconfirmed;
    }
    void open(Device& a, Device& b) {
        assert(connect(a, b) == Status::ok);
        run(10);
        assert(a.events.back() == Event::connected && b.events.back() == Event::connected);
    }
    Device& lower() { return list[0].hash < list[1].hash ? *all[0] : *all[1]; }
    Device& higher() { return &lower() == all[0].get() ? *all[1] : *all[0]; }

    std::uint64_t now = 1000;
    std::vector<std::unique_ptr<Device>> all;
    std::vector<PeerEntry> list;
    std::deque<Frame> queue;
    std::vector<Frame> log;
    std::function<bool(Frame&)> filter;  // false drops the frame
};

void Device::transmit(const Mac& to, Bytes message) {
    assert(!message.empty() && message.size() <= kMaxFrame);
    net.queue.push_back({mac, to, Data(message.begin(), message.end())});
    net.log.push_back(net.queue.back());
}

static std::vector<std::string> texts(const Device& d) {
    std::vector<std::string> all;
    for (const Data& m : d.messages) all.emplace_back(m.begin(), m.end());
    return all;
}

static void talk(Net& net, Device& a, Device& b) {
    for (Mode mode : {Mode::datagram, Mode::reliable}) {
        a.messages.clear();
        b.messages.clear();
        assert(net.send(a, b, "from a", mode) == Status::ok);
        assert(net.send(b, a, "from b", mode) == Status::ok);
        net.run(10);
        assert(texts(a) == std::vector<std::string>{"from b"} && texts(b) == std::vector<std::string>{"from a"});
    }
}

static void test_handshake_steps() {
    std::mt19937 noise(7);
    const auto fill = [&](MutBytes out) {
        for (auto& b : out) b = static_cast<std::uint8_t>(noise());
    };
    const Sid sid{1, 2, 3, 4};
    for (std::uint8_t byte : kSuites) {
        const Suite suite = *decode_suite(byte);
        Data seed(48), ek[2], dk[2];
        Drbg random;
        fill(seed);
        random.instantiate(seed, {});
        for (int i = 0; i < 2; ++i) {
            seed.resize(kem::kSeedSize);
            fill(seed);
            ek[i].resize(kem::ek_size(suite.identity));
            dk[i].resize(kem::dk_size(suite.identity));
            assert(kem::keygen(suite.identity, seed, ek[i], dk[i]));
        }
        Initiator a;
        Data hello(message_size(Type::hello, suite)), reply(message_size(Type::reply, suite));
        assert(a.start(suite, sid, ek[0], ek[1], random, hello));

        TrafficKeys keys_a, keys_b;
        const auto answer = [&](const Sid& s, Data message) {
            return respond(s, ek[0], ek[1], dk[1], message, random, reply, keys_b);
        };
        for (std::size_t at : {std::size_t{17}, hello.size() - 1, hello.size() - 60}) {
            Data changed = hello;
            changed[at] ^= 1;
            assert(!answer(sid, changed));
        }
        for (std::uint8_t other : kSuites) {
            Data changed(message_size(Type::hello, *decode_suite(other)));
            std::copy_n(hello.begin(), std::min(hello.size(), changed.size()), changed.begin());
            changed[0] = other;
            if (other >> 4 == byte >> 4 && other != byte) assert(!answer(sid, changed));
        }
        assert(!answer(Sid{1, 2, 3, 5}, hello));
        hello[1] ^= 1;  // the cookie is not part of the transcript
        assert(answer(sid, hello));

        for (std::size_t at : {std::size_t{0}, kem::ct_size(suite.session), reply.size() - 40, reply.size() - 1}) {
            Data changed = reply;
            changed[at] ^= 1;
            assert(!a.finish(changed, dk[0], keys_a));
        }
        Data wrong_reader = reply;
        assert(a.finish(reply, dk[0], keys_a));
        assert(keys_a.from_initiator == keys_b.from_initiator && keys_a.from_responder == keys_b.from_responder);
        assert(keys_a.from_initiator != keys_a.from_responder);
        // Without dk_A the traffic keys are different, so no Proof can be made.
        if (a.finish(wrong_reader, dk[1], keys_a)) assert(keys_a.from_initiator != keys_b.from_initiator);
    }
}

static void test_every_suite() {
    const struct {
        std::uint8_t suite;
        std::size_t request, key_reply, hello, reply, frames, on_air;
    } table[] = {
        {0x11, 801, 816, 1633, 1584, 6, 5062},    {0x12, 801, 816, 2017, 1904, 6, 5766},
        {0x13, 801, 816, 2401, 2384, 6, 6630},    {0x21, 1185, 1200, 1953, 1904, 6, 6470},
        {0x22, 1185, 1200, 2337, 2224, 6, 7174},  {0x23, 1185, 1200, 2721, 2704, 6, 8038},
        {0x31, 1569, 1584, 2433, 2384, 8, 8274},  {0x32, 1569, 1584, 2817, 2704, 8, 8978},
        {0x33, 1569, 1584, 3201, 3184, 10, 9918},
    };
    for (const auto& row : table) {
        Net net(2, *decode_suite(row.suite));
        net.open(net[0], net[1]);
        std::size_t sizes[6] = {}, frames[6] = {}, on_air = 0;
        for (const Frame& f : net.log) {
            const auto type = f.bytes[0];
            sizes[type] += f.bytes.size() - (f.type() == Type::record ? 0 : kPieceHeaderSize);
            ++frames[type];
            if (f.type() != Type::record) on_air += f.bytes.size() + 28 + 4;
        }
        assert(sizes[1] == row.request && sizes[2] == row.key_reply && sizes[3] == row.hello && sizes[4] == row.reply);
        assert(frames[1] + frames[2] + frames[3] + frames[4] == row.frames && on_air == row.on_air);
        assert(frames[5] == 2 && sizes[5] == 60);  // Ping and Empty

        // In a swap every frame is 30 bytes longer.
        net.log.clear();
        assert(net[0].node->swap(net[1].mac, net.now) == Status::ok);
        net.run(10);
        assert(net.log.size() == row.frames + 2);
        std::size_t total = 0;
        for (const Frame& f : net.log) {
            assert(f.type() == Type::record);
            total += f.bytes.size() + 28 + 4;
        }
        assert(total == row.on_air + 30 * row.frames + 2 * (30 + 28 + 4));
        talk(net, net[0], net[1]);
    }
}

static void test_messages() {
    Net net(2);
    Device &a = net[0], &b = net[1];
    net.open(a, b);
    assert(net.connect(a, b) == Status::ok);
    talk(net, a, b);
    a.messages.clear();
    b.messages.clear();

    net.log.clear();
    assert(net.send(a, b, std::string(kMaxDatagram, 'x'), Mode::datagram) == Status::ok);
    assert(net.log.back().bytes.size() == kMaxFrame);
    assert(net.send(a, b, std::string(kMaxDatagram + 1, 'x'), Mode::datagram) == Status::too_long);
    assert(net.send(a, b, std::string(kMaxReliable + 1, 'x'), Mode::reliable) == Status::too_long);
    assert(net.send(a, b, "", Mode::datagram) == Status::ok);
    net.run(10);
    assert(b.messages.size() == 2 && b.messages[0].size() == kMaxDatagram && b.messages[1].empty());

    // More messages than the window holds, both ways, in order.
    b.messages.clear();
    std::vector<std::string> sent;
    for (int i = 0; i < 32; ++i) {
        sent.push_back(std::to_string(i));
        assert(net.send(a, b, sent.back(), Mode::reliable) == Status::ok);
        assert(net.send(b, a, sent.back(), Mode::reliable) == Status::ok);
    }
    assert(net.send(a, b, "no", Mode::reliable) == Status::queue_full);
    net.run(10);
    assert(texts(a) == sent && texts(b) == sent);

    // Nothing is left to do except Pings.
    net.log.clear();
    net.run(29'000);
    assert(net.log.empty());
    net.run(60'000);
    assert(net.log.size() >= 4 && a.events.size() == 1 && b.events.size() == 1);

    const Mac stranger{9, 9, 9, 9, 9, 9};
    std::size_t unconfirmed;
    assert(a.node->connect(stranger, net.now) == Status::unknown_peer);
    assert(a.node->send(stranger, {}, Mode::datagram, net.now) == Status::unknown_peer);
    assert(a.node->swap(stranger, net.now) == Status::unknown_peer);
    assert(a.node->close(stranger, net.now, unconfirmed) == Status::unknown_peer);
}

static void test_send_connects() {
    Net net(2);
    Device &a = net[0], &b = net[1];
    assert(a.node->swap(b.mac, net.now) == Status::not_connected);
    assert(net.send(a, b, "lost", Mode::datagram) == Status::not_connected);
    net.run(10);
    assert(a.count(Event::connected) == 1 && b.messages.empty());
    net.close(a, b);
    net.run(10);

    // A waiting message makes the Proof a Resume: no frame more than needed.
    net.log.clear();
    assert(net.send(a, b, "kept", Mode::reliable) == Status::ok);
    net.run(10);
    assert(texts(b) == std::vector<std::string>{"kept"});
    assert(net.log.size() == 6 + 4);  // Resume, ACK, Reliable, ACK
}

static void test_close() {
    Net net(2);
    Device &a = net[0], &b = net[1];
    net.open(a, b);
    assert(net.close(a, b) == 0);
    net.run(10);
    assert(b.events.back() == Event::closed && a.events.back() == Event::connected);
    assert(b.node->swap(a.mac, net.now) == Status::not_connected);
    net.log.clear();
    net.run(120'000);
    assert(net.log.empty());

    // The other side sends its unconfirmed message in a new session.
    net.open(b, a);
    assert(net.send(b, a, "again", Mode::reliable) == Status::ok);
    net.close(a, b);
    net.run(100);
    assert(b.events.back() == Event::closed && a.messages.empty());
    net.run(1000);
    assert(texts(a) == std::vector<std::string>{"again"});

    net.filter = [](Frame&) { return false; };
    assert(net.send(a, b, "unknown", Mode::reliable) == Status::ok);
    net.run(10);
    assert(net.close(a, b) == 1);
    net.run(120'000);
    assert(b.events.back() == Event::disconnected);
}

static void test_swap() {
    Net net(2);
    Device &a = net[0], &b = net[1];
    net.open(a, b);
    assert(a.node->swap(b.mac, net.now) == Status::ok);
    assert(a.node->swap(b.mac, net.now) == Status::busy);
    for (int i = 0; i < 8; ++i) {
        assert(net.send(a, b, "d", Mode::datagram) == Status::ok && net.send(b, a, "r", Mode::reliable) == Status::ok);
    }
    net.run(10);
    assert(a.events.back() == Event::keys_swapped && b.events.back() == Event::keys_swapped);
    assert(b.messages.size() == 8 && a.messages.size() == 8);
    assert(b.node->swap(a.mac, net.now) == Status::busy);
    net.run(20'000);
    assert(b.node->swap(a.mac, net.now) == Status::ok);
    net.run(10);
    assert(a.count(Event::keys_swapped) == 2 && b.count(Event::keys_swapped) == 2);
    talk(net, a, b);

    // Each hour by itself, started by the initiator of the session, which is b now.
    net.run(3'600'000 - 100);
    assert(a.count(Event::keys_swapped) == 2);
    net.run(100);
    assert(a.count(Event::keys_swapped) == 3 && b.count(Event::keys_swapped) == 3);
    assert(a.count(Event::connected) == 1 && b.count(Event::connected) == 1);
}

static void test_swap_fails() {
    Net net(2);
    Device &a = net[0], &b = net[1];
    net.open(a, b);

    // The Hello never arrives, because everything as long as its first part is lost.
    net.filter = [](Frame& f) { return f.bytes.size() < 1400; };
    assert(a.node->swap(b.mac, net.now) == Status::ok);
    net.run(9'400);
    assert(a.events.back() == Event::swap_failed && b.events.size() == 1);
    talk(net, a, b);
    net.filter = nullptr;
    net.run(59'000);
    assert(a.count(Event::keys_swapped) == 0);
    net.run(1'000);
    assert(a.count(Event::keys_swapped) == 1 && b.count(Event::keys_swapped) == 1);

    // No Proof arrives: after 10 seconds a asks in the old session and goes on there.
    net.run(20'000);
    Sid old;
    std::copy_n(net.log.back().bytes.begin() + 1, 4, old.begin());
    net.filter = [&](Frame& f) { return std::equal(old.begin(), old.end(), f.bytes.begin() + 1); };
    assert(a.node->swap(b.mac, net.now) == Status::ok);
    net.run(9'900);
    assert(a.count(Event::swap_failed) == 1);
    net.run(200);
    assert(a.count(Event::swap_failed) == 2 && a.count(Event::disconnected) == 0);
    talk(net, a, b);

    // The Proof arrives but every Answer is lost, so a loses the session that b has replaced.
    net.run(20'000);
    net.filter = [&](Frame& f) { return f.from == a.mac || std::equal(old.begin(), old.end(), f.bytes.begin() + 1); };
    assert(a.node->swap(b.mac, net.now) == Status::ok);
    net.run(19'250);
    assert(b.events.back() == Event::keys_swapped && a.count(Event::disconnected) == 0);
    net.run(100);
    assert(a.events.back() == Event::disconnected);
    net.filter = nullptr;
    net.open(a, b);
}

static void test_simultaneous() {
    Net net(2);
    Device &a = net[0], &b = net[1];
    assert(net.connect(a, b) == Status::ok && net.connect(b, a) == Status::ok);
    net.run(20'000);
    assert(a.events == std::vector{Event::connected} && b.events == std::vector{Event::connected});
    talk(net, a, b);

    assert(a.node->swap(b.mac, net.now) == Status::ok && b.node->swap(a.mac, net.now) == Status::ok);
    net.run(20'000);
    assert(a.count(Event::keys_swapped) == 1 && b.count(Event::keys_swapped) == 1);
    assert(a.events.size() == 2 && b.events.size() == 2);
    talk(net, a, b);
}

static void test_one_way_start() {
    // The lower device starts after it has answered the other: its attempt wins.
    Net net(2);
    Device &low = net.lower(), &high = net.higher();
    net.filter = [&](Frame& f) { return f.type() != Type::record; };
    assert(net.connect(high, low) == Status::ok);
    net.run(10);
    net.filter = nullptr;
    assert(net.connect(low, high) == Status::ok);
    net.run(20'000);
    assert(low.events == std::vector{Event::connected} && high.events == std::vector{Event::connected});
    talk(net, low, high);
}

static void test_restart() {
    Net net(2);
    Device &a = net[0], &b = net[1];
    net.open(a, b);
    talk(net, a, b);
    net.boot(a);
    a.events.clear();
    // b notices only when the new Proof arrives, and what it had to say comes through.
    assert(net.send(b, a, "waiting", Mode::reliable) == Status::ok);
    net.open(a, b);
    assert(a.messages.size() == 2 && texts(a).back() == "waiting");
    talk(net, a, b);

    // b restarts and says nothing: a finds out by its Pings.
    net.boot(b);
    b.events.clear();
    net.run(39'250);
    assert(a.count(Event::disconnected) == 0);
    net.run(100);
    assert(a.events.back() == Event::disconnected && b.events.empty());
    net.open(b, a);
    talk(net, a, b);
}

static void test_absent_peer() {
    Net net(2);
    Device &a = net[0], &b = net[1];
    b.node = nullptr;
    assert(net.connect(a, b) == Status::ok);
    net.run(9'299);
    assert(net.log.size() == 5 && a.events.empty());
    for (const Frame& f : net.log) assert(f.bytes == net.log[0].bytes);
    net.run(1);
    assert(a.events == std::vector{Event::connect_failed});
    net.run(100'000);
    assert(net.log.size() == 5);

    // A waiting message: new attempts after 1, 2, 4 seconds and so on.
    assert(net.send(a, b, "wait", Mode::reliable) == Status::ok);
    net.run(9'300 + 1'000 + 9'300 + 1'999);
    assert(net.log.size() == 15 && a.count(Event::connect_failed) == 3);
    net.run(1);
    assert(net.log.size() == 16);
    net.boot(b);
    net.run(120'000);
    assert(texts(b) == std::vector<std::string>{"wait"});
}

static void test_wrong_peer() {
    // Device 1 is on the list with the hash of another key, so neither side accepts it.
    for (std::size_t starter : {0u, 1u}) {
        Net net(2);
        const PeerEntry right = net.list[0];
        net.list[0].hash[5] ^= 1;
        net.boot(net[1]);
        net.list[0] = right;
        Device &a = net[starter], &b = net[1 - starter];
        assert(net.connect(a, b) == Status::ok);
        net.run(30'000);
        assert(a.events == std::vector{Event::connect_failed} && b.events.empty());
        for (const Frame& f : net.log) assert(f.type() == Type::key_request || (starter == 1 && f.from == b.mac));
    }

    // A third device sends under the address of the first.
    Net net(3);
    net.filter = [&](Frame& f) {
        if (f.from == net[2].mac) f.from = net[0].mac;
        return true;
    };
    assert(net.connect(net[2], net[1]) == Status::ok);
    net.run(30'000);
    assert(net[1].events.empty() && net[2].events == std::vector{Event::connect_failed});

    // A set that the responder does not accept gets no answer.
    Net strict(2);
    strict[1].config.accepted_sessions = 1 << 3;
    strict.boot(strict[1]);
    assert(strict.connect(strict[0], strict[1]) == Status::ok);
    strict.run(30'000);
    for (const Frame& f : strict.log) assert(f.from == strict[0].mac && f.type() == Type::key_request);
    assert(strict[0].events == std::vector{Event::connect_failed});
}

static void test_tampering() {
    // One changed bit in each frame of the handshake: the real repeat still gets through.
    for (std::size_t target = 0; target < 8; ++target) {
        for (std::size_t from_end : {std::size_t{0}, std::size_t{25}}) {
            Net net(2);
            std::size_t number = 0;
            net.filter = [&](Frame& f) {
                if (number++ == target) *(f.bytes.end() - 1 - static_cast<std::ptrdiff_t>(from_end)) ^= 4;
                return true;
            };
            assert(net.connect(net[0], net[1]) == Status::ok);
            net.run(5'000);
            assert(net[0].events == std::vector{Event::connected} && net[1].events == std::vector{Event::connected});
        }
    }

    // Changed and repeated records.
    Net net(2);
    Device &a = net[0], &b = net[1];
    net.open(a, b);
    assert(net.send(a, b, "once", Mode::datagram) == Status::ok);
    const Frame real = net.queue.back();
    net.queue.clear();
    for (std::size_t i = 0; i < real.bytes.size(); ++i) {
        Frame forged = real;
        forged.bytes[i] ^= 0x80;
        net.deliver(forged);
        forged.bytes.resize(i);
        net.deliver(forged);
    }
    assert(b.messages.empty() && b.events.size() == 1 && net.queue.empty());
    net.deliver(real);
    net.deliver(real);
    assert(texts(b) == std::vector<std::string>{"once"});
    talk(net, a, b);
}

static void test_one_lost_frame() {
    // Each frame of a first connection and of a swap is lost once.
    for (std::size_t target = 0; target < 8; ++target) {
        Net net(2);
        std::size_t number = 0;
        net.filter = [&](Frame&) { return number++ != target; };
        for (Event event : {Event::connected, Event::keys_swapped}) {
            number = 0;
            const Status status =
                event == Event::connected ? net.connect(net[0], net[1]) : net[0].node->swap(net[1].mac, net.now);
            assert(status == Status::ok);
            net.run(600);
            assert(net[0].events.back() == event && net[1].events.back() == event);
            net.filter = nullptr;
            talk(net, net[0], net[1]);
            net.filter = [&](Frame&) { return number++ != target; };
        }
        assert(net[0].events.size() == 2 && net[1].events.size() == 2);
    }
}

static void test_pending_limits() {
    Net net(7);
    Device& target = net[0];
    net.filter = [](Frame& f) { return f.type() != Type::record; };  // no Proof arrives
    const auto answered = [&] {
        std::vector<Mac> macs;
        for (const Frame& f : net.log) {
            if (f.type() == Type::reply && std::ranges::find(macs, f.to) == macs.end()) macs.push_back(f.to);
        }
        return macs.size();
    };
    for (std::size_t i = 1; i < 7; ++i) assert(net.connect(net[i], target) == Status::ok);
    net.run(1'999);
    assert(answered() == 4);
    net.run(2'000);
    assert(answered() == 6);  // the oldest slots were free to take after 2 seconds

    // The stored Reply is repeated every 200 ms at most, and not after 10 seconds.
    Net pair(2);
    pair.filter = net.filter;
    assert(pair.connect(pair[0], pair[1]) == Status::ok);
    pair.run(0);
    const auto hello = *std::ranges::find(pair.log, Type::hello, &Frame::type);
    pair.log.clear();
    for (int i = 0; i < 1500; ++i) {
        pair.deliver(hello);
        pair.queue.clear();
        pair.run(10);
    }
    const auto replies = std::ranges::count(pair.log, Type::reply, &Frame::type);
    assert(replies >= 2 * 48 && replies <= 2 * 50);
}

static void test_recorded_handshake() {
    Net net(2);
    Device &a = net[0], &b = net[1];
    net.open(a, b);
    const std::vector<Frame> recorded = net.log;
    const auto replay = [&] {
        net.log.clear();
        for (const Frame& f : recorded) net.deliver(f);
        net.queue.clear();
        net.run(10);
    };
    replay();
    assert(net.log.empty());  // the sid belongs to the open session
    net.close(a, b);
    net.run(10);
    for (std::uint64_t wait : {0, 5'000, 20'000}) {
        net.run(wait);
        replay();
        for (const Frame& f : net.log) assert(f.type() == Type::key_reply);
        assert(b.events.size() == 2);
    }
    net.open(a, b);
}

static void test_callbacks() {
    // The application closes, sends and connects from inside the callbacks.
    Net net(2);
    Device &a = net[0], &b = net[1];
    b.when_event = [&](const Mac& peer, Event event) {
        if (event == Event::connected) assert(b.node->send(peer, {}, Mode::datagram, net.now) == Status::ok);
        if (event == Event::closed) b.node->connect(peer, net.now);
    };
    a.when_message = [&](const Mac& peer) {
        std::size_t unconfirmed;
        if (a.messages.size() == 1) a.node->close(peer, net.now, unconfirmed);
    };
    assert(net.connect(a, b) == Status::ok);
    net.run(100);
    assert(a.count(Event::connected) == 2 && b.count(Event::connected) == 2 && b.count(Event::closed) == 1);

    b.messages.clear();
    b.when_message = [&](const Mac& peer) {
        std::size_t unconfirmed;
        if (b.messages.size() == 3) b.node->close(peer, net.now, unconfirmed);
    };
    // Messages 2 to 5 are held until 1 arrives again. The close happens while they are handed over.
    std::size_t reliable = 0;
    net.filter = [&](Frame& f) { return f.bytes.size() != 30 + 4 + 40 || reliable++ != 0; };
    for (char c : std::string("12345")) net.send(a, b, std::string(40, c), Mode::reliable);
    net.run(600);
    assert(b.messages.size() == 3 && a.events.back() == Event::closed);
    b.when_message = nullptr;
    net.run(5'000);
    assert(a.events.back() == Event::connected && b.messages.back() == Data(40, '5'));
    // Message 3 is delivered, but the Close came before its ACK. b has kept the number, so nothing comes twice.
    assert(b.messages.size() == 5);
}

static void test_lost_session_keeps_messages() {
    Net net(2);
    Device &a = net[0], &b = net[1];
    net.open(a, b);
    net.filter = [&](Frame& f) { return f.from != b.mac; };  // b hears a, but its ACKs are lost
    for (char c : std::string("abc")) assert(net.send(a, b, std::string(1, c), Mode::reliable) == Status::ok);
    net.run(9'400);
    assert(a.events.back() == Event::disconnected);
    net.filter = nullptr;
    net.run(30'000);
    assert(a.count(Event::connected) == 2);
    assert(texts(b) == (std::vector<std::string>{"a", "b", "c"}));
}

static void test_create() {
    Net net(2);
    Device& a = net[0];
    a.config.accepted_sessions = 1 << 4;
    assert(!Node::create(a.config, a.secrets, net.list, a, 0));
    a.config.accepted_sessions = 0;
    assert(Node::create(a.config, a.secrets, net.list, a, 0));
    std::array<std::uint8_t, 48> hardware{};
    const Secrets first = make_secrets(hardware), second = make_secrets(hardware);
    hardware[47] = 1;
    assert(first.seed == second.seed && first.coin == second.coin && make_secrets(hardware).seed != first.seed);
}

static void test_randomness() {
    // New hardware bytes for each attempt and each Reply, in a swap too.
    Net net(2);
    Device &a = net[0], &b = net[1];
    a.entropy_calls = b.entropy_calls = 0;
    net.open(a, b);
    assert(a.entropy_calls == 1 && b.entropy_calls == 1);
    assert(b.node->swap(a.mac, net.now) == Status::ok);
    net.run(10);
    assert(a.count(Event::keys_swapped) == 1 && a.entropy_calls == 2 && b.entropy_calls == 2);

    // Hardware that repeats itself does not repeat the values of a device with another coin secret.
    std::vector<Data> requests;
    for (const std::uint8_t coin : std::initializer_list<std::uint8_t>{1, 1, 2}) {
        a.rng.seed(5);
        a.secrets.coin.fill(coin);
        net.boot(a);
        assert(net.connect(a, b) == Status::ok);
        requests.push_back(net.log.back().bytes);
    }
    assert(requests[0] == requests[1] && requests[0] != requests[2]);
}

static void test_drops() {
    using Drops = std::vector<Drop>;
    Net net(3);
    Device &a = net[0], &b = net[1], &other = net[2];
    net.open(a, b);
    talk(net, a, b);
    assert(a.node->swap(b.mac, net.now) == Status::ok);
    net.run(10);
    talk(net, a, b);
    assert(a.drops.empty() && b.drops.empty());  // nothing to report while all is well

    const auto first = [](const Net& n, Type type) { return *std::ranges::find(n.log, type, &Frame::type); };
    const auto reported = [](Net& n, Device& to, const Frame& frame) {
        to.drops.clear();
        n.deliver(frame);
        return to.drops;
    };
    assert(net.send(a, b, "data", Mode::datagram) == Status::ok);
    const Frame data = net.log.back();
    net.run(0);
    assert(reported(net, b, data) == Drops{Drop::repeated});
    Frame changed = data;
    changed.bytes[5] = 200;  // a counter that was not used yet
    assert(reported(net, b, changed) == Drops{Drop::bad_tag});
    changed.bytes[1] ^= 1;
    assert(reported(net, b, changed) == Drops{Drop::unexpected});
    changed.bytes.resize(3);
    assert(reported(net, b, changed) == Drops{Drop::malformed});
    changed.from = {2, 9, 9, 9, 9, 9};
    assert(reported(net, b, changed) == Drops{Drop::unknown_sender});
    assert(reported(net, a, first(net, Type::reply)) == Drops{Drop::unexpected});

    Frame request = first(net, Type::key_request);
    request.bytes[1] ^= 1;  // the open session uses the sid
    request.from = other.mac;
    assert(reported(net, b, request) == Drops{Drop::wrong_key});
    request.bytes[6] = 0x99;
    assert(reported(net, b, request) == Drops{Drop::wrong_suite});

    // Nobody answers the Hellos of these with a session, because no Proof arrives.
    Net many(7);
    many.filter = [](Frame& f) { return f.type() != Type::record; };
    for (std::size_t i = 1; i < 7; ++i) assert(many.connect(many[i], many[0]) == Status::ok);
    many.run(0);
    assert((many[0].drops == Drops{Drop::busy, Drop::busy}));
    Frame hello = first(many, Type::hello);
    assert(reported(many, many[0], hello).empty());  // a repeat is answered with the same Reply
    hello.bytes[7] ^= 1;
    assert(reported(many, many[0], hello) == Drops{Drop::bad_cookie});
}

int main() {
    assert(crypto_init());
    test_handshake_steps();
    test_every_suite();
    test_messages();
    test_send_connects();
    test_close();
    test_swap();
    test_swap_fails();
    test_simultaneous();
    test_one_way_start();
    test_restart();
    test_absent_peer();
    test_wrong_peer();
    test_tampering();
    test_one_lost_frame();
    test_pending_limits();
    test_recorded_handshake();
    test_callbacks();
    test_lost_session_keeps_messages();
    test_create();
    test_randomness();
    test_drops();
}
