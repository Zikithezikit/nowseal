// The whole protocol over a simulated radio.
// Arguments: the number of random runs and the first seed, or the name of one scripted case.
#include <malloc.h>

#include <charconv>
#include <cstring>
#include <new>

#include "sim.hpp"

using namespace nowseal;
using namespace nowseal::sim;

// Looks for a key in all memory that is given back.
static struct {
    const Key* key;
    std::size_t blocks;
    bool found;
} g_freed;

[[gnu::noinline]] void* operator new(std::size_t size) {
    if (void* p = std::malloc(size)) return p;
    throw std::bad_alloc();
}
[[gnu::noinline]] void* operator new(std::size_t size, const std::nothrow_t&) noexcept { return std::malloc(size); }
[[gnu::noinline]] void operator delete(void* p) noexcept {
    if (p != nullptr && g_freed.key != nullptr) {
        ++g_freed.blocks;
        if (memmem(p, malloc_usable_size(p), g_freed.key->data(), g_freed.key->size())) g_freed.found = true;
    }
    std::free(p);
}
[[gnu::noinline]] void operator delete(void* p, std::size_t) noexcept { operator delete(p); }

static constexpr Id A = 0, B = 1, C = 2, D = 3;
static constexpr std::uint8_t kAllSessions = 0b1110;

static void two(Sim& s, Suite suite = {}) {
    s.add(suite);
    s.add(suite);
    s.start();
}

static std::size_t bad_events(Sim& s, Time since = 0) {
    std::size_t n = 0;
    for (Id i = 0; i < s.size(); ++i) {
        n += static_cast<std::size_t>(std::ranges::count_if(s[i].events, [&](const Device::Seen& e) {
            return e.at >= since && e.event != Event::connected && e.event != Event::keys_swapped;
        }));
    }
    return n;
}

static std::size_t frames(Sim& s, Id from, Type type, std::size_t since = 0) {
    return static_cast<std::size_t>(
        std::count_if(s.air.begin() + static_cast<std::ptrdiff_t>(since), s.air.end(),
                      [&](const Frame& f) { return f.from == from && type_of(f) == type; }));
}

static std::size_t swaps(Sim& s, Id a, Id b) { return s[a].count(b, Event::keys_swapped); }

// Both directions work now, without a new session. The keys may be swapped meanwhile.
static void check_working(Sim& s, Id a, Id b) {
    const auto before = s.delivered;
    const auto changes = [&] {
        const auto of = [&](Id id, Id peer) {
            return std::ranges::count_if(
                s[id].events, [&](const Device::Seen& e) { return e.peer == peer && e.event != Event::keys_swapped; });
        };
        return of(a, b) + of(b, a);
    };
    const auto changes_before = changes();
    for (const auto [from, to] : {std::pair{a, b}, std::pair{b, a}}) {
        CHECK(s.send(from, to, Mode::datagram) == Status::ok);
        CHECK(s.send(from, to, Mode::reliable) == Status::ok);
    }
    s.run(200);
    CHECK(s.delivered[0] == before[0] + 2 && s.all_delivered(a, b) && s.all_delivered(b, a));
    CHECK(changes() == changes_before);
}

// Whatever happened before: once the radio works again, both sides find each other and lose nothing they promised.
static void check_recovery(Sim& s) {
    s.calm_down();
    for (Id i = 0; i < s.size(); ++i) {
        if (!s[i].node) s.power_on(i);
        s[i].message_hook = nullptr;
        s[i].event_hook = nullptr;
    }
    const auto all = [&](auto condition) {
        for (Id i = 0; i < s.size(); ++i) {
            for (Id j = 0; j < s.size(); ++j) {
                if (i != j && !condition(i, j)) return false;
            }
        }
        return true;
    };
    all([&](Id i, Id j) { return s.send(i, j, Mode::reliable), true; });
    CHECK(
        s.run_until(kRecovery, [&] { return all([&](Id i, Id j) { return s.all_delivered(i, j) && s.open(i, j); }); }));
    s.run(kTiming.pending);  // the end of anything that was still pending
    all([&](Id i, Id j) { return i > j || (check_working(s, i, j), true); });
    const Time settled = s.now;
    s.run(2 * kTiming.ping);
    CHECK(bad_events(s, settled) == 0);
}

static void send_both_ways(Sim& s, Id a, Id b) {
    for (const Mode mode : {Mode::datagram, Mode::reliable}) {
        s.send(a, b, mode);
        s.send(b, a, mode);
    }
}

static void load(Sim& s, Time duration, Time every) {
    for (Time t = 0; t < duration; t += every) {
        send_both_ways(s, A, B);
        s.run(every);
    }
}

// Interface.

static void statuses() {
    Sim s;
    for (int i = 0; i < 3; ++i) s.add();
    s.start();
    CHECK(s[A].node->peer_count() == 2);
    CHECK(s[A].node->peer(0) == Sim::mac(B) && s[A].node->peer(1) == Sim::mac(C));
    CHECK(s[C].node->peer(0) == Sim::mac(A) && s[C].node->peer(1) == Sim::mac(B));

    for (const Mac& unknown : {Sim::mac(A), Sim::mac(7), Mac{}}) {
        std::size_t unconfirmed = 0;
        CHECK(s[A].node->connect(unknown, 1000) == Status::unknown_peer);
        CHECK(s[A].node->send(unknown, Data(4), Mode::datagram, 1000) == Status::unknown_peer);
        CHECK(s[A].node->send(unknown, Data(4), Mode::reliable, 1000) == Status::unknown_peer);
        CHECK(s[A].node->swap(unknown, 1000) == Status::unknown_peer);
        CHECK(s[A].node->close(unknown, 1000, unconfirmed) == Status::unknown_peer && unconfirmed == 0);
    }
    s.run(5 * kSecond);
    CHECK(s.air.empty());

    CHECK(s.swap(A, B) == Status::not_connected);
    CHECK(s.close(A, B) != Status::unknown_peer);
    CHECK(s.connect(A, B) == Status::ok);
    CHECK(s.connect(A, B) == Status::ok);
    CHECK(s.swap(A, B) == Status::not_connected);
    s.run(kSecond);
    CHECK(s.both_open(A, B) && s.connect(A, B) == Status::ok && s.connect(B, A) == Status::ok);
    CHECK(frames(s, A, Type::key_request) == 1 && frames(s, B, Type::key_request) == 0);

    CHECK(s.send_raw(A, B, Data(kMaxDatagram + 1), Mode::datagram) == Status::too_long);
    CHECK(s.send_raw(A, B, Data(kMaxReliable + 1), Mode::reliable) == Status::too_long);
    CHECK(s.send(A, B, Mode::datagram, 1442) == Status::ok);
    CHECK(s.send(A, B, Mode::reliable, 1438) == Status::ok);
    CHECK(s.send_raw(A, B, {}, Mode::datagram) == Status::ok);
    CHECK(s.send_raw(A, B, {}, Mode::reliable) == Status::ok);
    s.run(100);
    CHECK(s.delivered[0] == 1 && s.delivered[1] == 1 && s[B].messages.size() == 4);
    CHECK(std::ranges::count_if(s[B].messages, [](const Device::Got& m) { return m.data.empty(); }) == 2);
    CHECK(s[C].events.empty() && bad_events(s) == 0);
}

static void queue_limits() {
    Sim s;
    two(s);
    for (int i = 0; i < 32; ++i) CHECK(s.send(A, B, Mode::reliable) == Status::ok);
    CHECK(s.send(A, B, Mode::reliable) == Status::queue_full);
    std::size_t unconfirmed = 0;
    s.close(A, B, &unconfirmed);
    CHECK(unconfirmed == 32);

    for (int i = 0; i < 11; ++i) CHECK(s.send(A, B, Mode::reliable, 1438) == Status::ok);
    CHECK(s.send(A, B, Mode::reliable, 1438) == Status::queue_full);
    CHECK(s.send(A, B, Mode::reliable, 16 * 1024 - 11 * 1438) == Status::ok);
    CHECK(s.send(A, B, Mode::reliable, 16) == Status::queue_full);
    CHECK(s.send(A, B, Mode::datagram) == Status::not_connected);  // datagrams never wait
    s.run(kSecond);
    CHECK(s.delivered[1] == 12 && s.delivered[0] == 0 && s.all_delivered(A, B));
    s.close(A, B, &unconfirmed);
    CHECK(unconfirmed == 0);
}

// Opening a session.

static void every_suite() {
    struct Row {
        std::uint8_t suite;
        std::size_t frames, bytes;  // up to the Reply, from "Message sizes"
    };
    constexpr std::array kTable{Row{0x11, 6, 5062}, Row{0x12, 6, 5766}, Row{0x13, 6, 6630},
                                Row{0x21, 6, 6470}, Row{0x22, 6, 7174}, Row{0x23, 6, 8038},
                                Row{0x31, 8, 8274}, Row{0x32, 8, 8978}, Row{0x33, 10, 9918}};
    for (const Row& row : kTable) {
        g_scenario = format("every_suite 0x%02x", row.suite);
        Sim s(row.suite);
        two(s, *decode_suite(row.suite));
        CHECK(s.connect(A, B) == Status::ok);
        s.run(20 * kSecond);
        CHECK(s.both_open(A, B));
        std::size_t bytes = 0;
        CHECK(s.air.size() == row.frames + 2);
        for (std::size_t i = 0; i < row.frames; ++i) bytes += s.air[i].data.size() + 32;
        CHECK(bytes == row.bytes);
        CHECK(s.air[row.frames].from == A && s.air[row.frames].data.size() == 30);          // the Proof, a Ping
        CHECK(s.air[row.frames + 1].from == B && s.air[row.frames + 1].data.size() == 30);  // the Answer, an Empty
        check_working(s, A, B);
        CHECK(s.swap(B, A) == Status::ok);
        s.run(kSecond);
        CHECK(swaps(s, A, B) == 1 && swaps(s, B, A) == 1);
        check_working(s, A, B);
    }
}

static void mixed_suites() {
    Sim s;
    s.add({Strength::k768, Strength::k1024}, kAllSessions);
    s.add({Strength::k768, Strength::k512}, kAllSessions);
    s.start();
    s.open_session(A, B);
    CHECK(s.air[0].data[6] == 0x23);
    check_working(s, A, B);
    s.swap(B, A);
    s.run(kSecond);
    CHECK(swaps(s, A, B) == 1);

    // A new session that opens by itself keeps the suite of the last one.
    s.power_off(A);
    s.send(B, A, Mode::reliable);
    const std::size_t before = s.air.size();
    s.run(kTiming.retry * 40);
    s.power_on(A);
    CHECK(s.run_until(kRecovery, [&] { return s.both_open(A, B); }));
    const auto request = std::find_if(s.air.begin() + static_cast<std::ptrdiff_t>(before), s.air.end(),
                                      [](const Frame& f) { return type_of(f) == Type::key_request; });
    CHECK(request->from == B && request->data[6] == 0x23);

    // Without a last session it is the device's own.
    Sim other;
    other.add({Strength::k768, Strength::k1024}, kAllSessions);
    other.add({Strength::k768, Strength::k512}, kAllSessions);
    other.start();
    other.open_session(B, A);
    CHECK(other.air[0].data[6] == 0x21);
    check_working(other, A, B);
}

static void refused_session_set() {
    Sim s;
    s.add({Strength::k768, Strength::k512});
    s.add();
    s.start();
    s.connect(A, B);
    s.run(60 * kSecond);
    CHECK(s[A].count(B, Event::connect_failed) == 1 && s[A].events.size() == 1 && s[B].events.empty());
    CHECK(frames(s, A, Type::key_request) == 5 && s.air.size() == 5);  // silence, and no weaker or other suite
    for (const Frame& f : s.air) CHECK(f.data[6] == 0x21);
}

static void wrong_devices() {
    // The list of B has another hash for A, then the other way round.
    for (const Id wrong : {A, B}) {
        Sim s;
        s.add();
        s.add();
        const Id reader = wrong == A ? B : A;
        s[reader].peers = s.list();
        s[reader].peers[wrong].hash[31] ^= 1;
        s.start();
        s.connect(A, B);
        s.run(20 * kSecond);
        CHECK(s[A].count(B, Event::connect_failed) == 1 && s[A].events.size() == 1 && s[B].events.empty());
        CHECK(frames(s, B, Type::key_reply) == (wrong == A ? 0u : 5u));
        CHECK(frames(s, A, Type::hello) == 0);
    }

    // The list has the hash of something that is not a key.
    Sim t;
    t.add();
    t.add();
    Data not_a_key = t.identity_key(A).first;
    std::fill_n(not_a_key.begin(), 3, std::uint8_t{255});
    t[B].peers = t.list();
    t[B].peers[A].hash = sha256({not_a_key});
    t.start();
    HandMade broken(t, {}, not_a_key, not_a_key);
    for (const Data& f : pieces(Type::key_request, broken.sid, broken.key_request())) t.inject(A, B, f);
    t.run(kSecond);
    CHECK(t.air.empty());

    // C is on nobody's list.
    Sim s;
    for (int i = 0; i < 3; ++i) s.add();
    const auto list = s.list();
    s[A].peers = s[B].peers = {list[A], list[B]};
    s.start();
    CHECK(s[A].node->peer_count() == 1 && s.connect(A, C) == Status::unknown_peer);
    s.connect(C, A);
    s.run(20 * kSecond);
    CHECK(frames(s, A, Type::key_reply) == 0 && s[A].events.empty());
    // Its frames under the address of B, and with the key of A itself.
    for (const Frame& f : std::vector(s.air)) s.inject(B, A, f.data);
    const auto [own, unused] = s.identity_key(A);
    HandMade mirror(s, {}, own, own);
    for (const Data& f : pieces(Type::key_request, mirror.sid, mirror.key_request())) s.inject(B, A, f);
    s.run(kSecond);
    CHECK(frames(s, A, Type::key_reply) == 0 && s[A].events.empty());
    s.open_session(A, B);
    check_working(s, A, B);
}

// A handshake with the frames lost for which lose() says so. It has to work in one attempt.
template <typename Lose>
static void connect_with_loss(std::uint64_t seed, Suite suite, Lose lose) {
    Sim s(seed);
    two(s, suite);
    std::size_t number = 0;
    s.tap = [&](const Frame&) { return !lose(number++); };
    s.connect(A, B);
    CHECK(s.run_until(kAttempt, [&] { return s.both_open(A, B); }));
    s.tap = nullptr;
    s.run(kTiming.pending);
    CHECK(bad_events(s) == 0 && s[A].events.size() == 1 && s[B].events.size() == 1);
    check_working(s, A, B);
}

static void connect_loses_frames() {
    for (const std::uint8_t suite : std::initializer_list<std::uint8_t>{0x22, 0x33}) {
        for (std::size_t i = 0; i < 12; ++i) {
            for (std::size_t j = i; j < 12; ++j) {
                g_scenario = format("connect_loses_frames 0x%02x, %zu and %zu", suite, i, j);
                connect_with_loss(1, *decode_suite(suite), [&](std::size_t n) { return n == i || n == j; });
            }
        }
    }
    for (std::uint64_t seed = 0; seed < 100; ++seed) {
        g_scenario = format("connect_loses_frames: repeats and reordering, seed %zu", std::size_t{seed});
        Sim s(seed);
        two(s, {});
        s.faults = {.repeat = 0.5, .delay = 90};
        // Part 1 of a Hello is lost if it overtakes part 0, which can happen to every copy of one attempt.
        std::size_t attempts = 0;
        do {
            CHECK(++attempts <= 3);
            s.connect(A, B);
        } while (!s.run_until(kAttempt, [&] { return s.both_open(A, B); }));
        s.calm_down();
        check_working(s, A, B);
        CHECK(bad_events(s) == attempts - 1);
    }
}

// Every copy but the last one is lost, then every copy.
static void connect_loses_one_step() {
    struct Step {
        Id from;
        Type type;
        std::uint8_t part;
        Time fails_after;
    };
    constexpr Time kSilence = kRetries;
    for (const Step step : {Step{A, Type::key_request, 0, kSilence}, Step{B, Type::key_reply, 0, kSilence},
                            Step{A, Type::hello, 0, kSilence}, Step{A, Type::hello, 1, kSilence},
                            Step{B, Type::reply, 0, kSilence}, Step{B, Type::reply, 1, kSilence},
                            Step{A, Type::record, 0, kTiming.pending}, Step{B, Type::record, 0, kTiming.pending}}) {
        for (const int lost : {4, 1000}) {
            g_scenario = format("connect_loses_one_step: type %d part %d, %d copies", static_cast<int>(step.type),
                                step.part, lost);
            Sim s;
            two(s);
            int left = lost;
            Time first_lost = 0;
            s.tap = [&](const Frame& f) {
                const bool match = f.from == step.from && type_of(f) == step.type &&
                                   (step.type == Type::record || f.data[5] == step.part);
                if (!match || left == 0) return true;
                if (left-- == lost) first_lost = s.now;
                return false;
            };
            s.connect(A, B);
            const bool works = lost == 4;
            CHECK(s.run_until(kAttempt, [&] { return !s[A].events.empty(); }));
            CHECK(s.open(A, B) == works);
            if (!works) {
                CHECK(s[A].events[0].event == Event::connect_failed);
                CHECK(s.now - first_lost >= step.fails_after - 300 && s.now - first_lost <= step.fails_after + 300);
                const std::size_t sent = s.air.size();
                s.run(kTiming.pending + 5 * kSecond);  // no new attempt, because nothing is waiting
                CHECK(frames(s, A, Type::key_request, sent) == 0);
                s.tap = nullptr;
                CHECK(s.connect(A, B) == Status::ok);
                CHECK(s.run_until(kTiming.pending, [&] { return s.open(A, B); }));
            }
            s.calm_down();
            s.run(kSecond);
            check_working(s, A, B);
        }
    }
}

static void both_connect() {
    for (std::uint64_t seed = 1; seed <= 2; ++seed) {
        for (const Time gap : {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 300, 301, 302, 305}) {
            for (const Id first : {A, B}) {
                for (std::size_t lost = 0; lost < (gap < 14 ? 14u : 1u); ++lost) {
                    g_scenario = format("both_connect: seed %zu, %c first, %zu ms, frame %zu lost", std::size_t{seed},
                                        static_cast<char>('A' + first), std::size_t{gap}, lost);
                    Sim s(seed);
                    two(s);
                    std::size_t number = 0;
                    s.tap = [&](const Frame&) { return ++number != lost; };
                    s.connect(first, 1 - first);
                    s.run(gap);
                    s.connect(1 - first, first);
                    CHECK(s.run_until(kAttempt, [&] { return s.both_open(A, B); }));
                    s.tap = nullptr;
                    s.run(2 * kAttempt);
                    CHECK(s[A].events.size() == 1 && s[B].events.size() == 1);
                    if (gap == 0) {
                        const Id winner = s.lower(A, B);
                        CHECK(frames(s, winner, Type::key_reply) == 0);
                        const auto request =
                            std::ranges::find_if(s.air, [&](const Frame& f) { return f.from == winner; });
                        CHECK(sid_of(*request) == sid_of(s.air.back()));
                    }
                    check_working(s, A, B);
                }
            }
        }
    }
}

// Hot swap.

template <typename Lose>
static void swap_under_load(std::uint64_t seed, int mode, Time gap, Lose lose) {
    Sim s(seed);
    two(s);
    s.open_session(A, B);
    load(s, 50, 5);
    std::size_t number = 0, lost = 0;
    s.tap = [&](const Frame&) {
        const bool drop = lose(number++);
        lost += drop;
        return !drop;
    };
    if (mode == 0) {
        CHECK(s.swap(A, B) == Status::ok);
    } else if (mode == 1) {
        CHECK(s.swap(B, A) == Status::ok);
    } else {
        CHECK(s.swap(A, B) == Status::ok);
        s.run(gap);
        s.swap(B, A);
    }
    load(s, 800, 5);
    s.tap = nullptr;
    CHECK(s.run_until(kAttempt, [&] { return s.all_delivered(A, B) && s.all_delivered(B, A); }));
    s.run(5 * kSecond);
    CHECK(swaps(s, A, B) == 1 && swaps(s, B, A) == 1);
    CHECK(s[A].events.size() == 2 && s[B].events.size() == 2);
    // The application does not notice the swap: only a lost frame can cost a datagram.
    CHECK(s.accepted[0] - s.delivered[0] <= lost);
    check_working(s, A, B);
    s.run(kTiming.overlap + 2 * kTiming.ping);
    CHECK(bad_events(s) == 0);
}

static void swap_loses_frames() {
    for (int mode = 0; mode < 3; ++mode) {
        for (std::size_t lost = 0; lost < 45; ++lost) {
            g_scenario = format("swap_loses_frames: mode %d, from frame %zu", mode, lost);
            swap_under_load(lost, mode, lost % 9, [&](std::size_t n) { return n == lost; });
        }
        for (std::size_t lost = 0; lost < 40; lost += 2) {
            g_scenario = format("swap_loses_frames: mode %d, 12 from frame %zu", mode, lost);
            swap_under_load(lost, mode, lost % 9, [&](std::size_t n) { return n >= lost && n < lost + 12; });
        }
    }
}

static void swap_twice() {
    Sim s;
    two(s);
    s.open_session(A, B);
    CHECK(s.swap(A, B) == Status::ok);
    s.run(100);
    const Time swapped = s.now;
    CHECK(swaps(s, A, B) == 1 && swaps(s, B, A) == 1);
    // Not while the older session is still draining.
    CHECK(s.swap(A, B) == Status::busy && s.swap(B, A) == Status::busy);
    s.run(kTiming.overlap - kSecond);
    CHECK(s.swap(A, B) == Status::busy);
    CHECK(s.now < swapped + kTiming.overlap);
    s.run(2 * kSecond);
    CHECK(s.swap(B, A) == Status::ok);
    s.run(kSecond);
    CHECK(swaps(s, A, B) == 2 && swaps(s, B, A) == 2 && bad_events(s) == 0);
    check_working(s, A, B);
}

// A message in the middle of its longest wait is sent again as soon as there are new keys.
static void swap_sends_again() {
    Sim s;
    two(s);
    s.open_session(A, B);
    s.send(A, B, Mode::reliable);
    s.run(100);
    CHECK(s.all_delivered(A, B));
    const std::size_t message_size = kRecordHeaderSize + 1 + 4 + 40 + kTagSize;
    s.tap = [&](const Frame& f) { return f.data.size() != message_size || swaps(s, A, B) > 0; };
    const std::size_t sent = s.air.size();
    s.send(A, B, Mode::reliable);
    CHECK(s.run_until(4 * kSecond, [&] { return s.air.size() == sent + 4; }));
    CHECK(s.swap(A, B) == Status::ok);
    s.run(100);
    CHECK(swaps(s, A, B) == 1 && s.all_delivered(A, B));
}

// The initiator of the session swaps after an hour. If it does not, the other side does 60 seconds later.
static void swap_by_itself() {
    for (const bool initiator_forgets : {false, true}) {
        Sim s;
        s.add();
        s.add();
        if (initiator_forgets) s[A].config.timing.swap = 100'000'000;
        s.start();
        s.open_session(A, B);
        const Time due = kTiming.swap + (initiator_forgets ? kTiming.swap_fallback : 0);
        s.run(due - s.now - kSecond);
        CHECK(s[A].events.size() == 1 && s[B].events.size() == 1);
        s.run(3 * kSecond);
        CHECK(swaps(s, A, B) == 1 && swaps(s, B, A) == 1);
        CHECK(bad_events(s) == 0);
        check_working(s, A, B);
        s.run(kTiming.swap + 2 * kTiming.swap_fallback);
        CHECK(swaps(s, A, B) == 2 && swaps(s, B, A) == 2);
    }
}

static void swap_fails() {
    // No answer to the request, no Proof, no Answer. Handshake messages in a swap are the only long records here.
    enum class Lost { request, answers, proofs, confirmations_for_a_while, confirmations };
    for (const Lost lost :
         {Lost::request, Lost::answers, Lost::proofs, Lost::confirmations_for_a_while, Lost::confirmations}) {
        g_scenario = format("swap_fails: %d", static_cast<int>(lost));
        Sim s;
        two(s);
        s.open_session(A, B);
        const Sid old_sid = sid_of(s.air.back());
        const Time start = s.now;
        s.tap = [&](const Frame& f) {
            const bool is_long = f.data.size() > 500, is_new = sid_of(f) != old_sid;
            switch (lost) {
                case Lost::request:
                    return !(f.from == A && is_long);
                case Lost::answers:
                    return !(f.from == B && is_long);
                case Lost::proofs:
                    return !(f.from == A && is_new);
                case Lost::confirmations_for_a_while:
                    return !(f.from == B && is_new && s.now < start + kTiming.pending - kSecond);
                case Lost::confirmations:
                    return !(f.from == B && is_new);
            }
            return true;
        };
        CHECK(s.swap(A, B) == Status::ok);
        s.run(kTiming.pending - 2 * kSecond);
        if (lost == Lost::confirmations) {
            // B has switched and A never hears it, so the peer is lost for A. The old session must not come back.
            CHECK(s.run_until(kRetries + 5 * kSecond, [&] { return !s.open(A, B); }));
            CHECK(s[A].count(B, Event::disconnected) == 1);
            check_recovery(s);
            continue;
        }
        // The old session works all the time.
        if (lost != Lost::confirmations_for_a_while) check_working(s, A, B);
        s.run(kRetries + 3 * kSecond);
        CHECK(s[A].count(B, Event::disconnected) == 0 && s[B].count(A, Event::disconnected) == 0);
        if (lost == Lost::confirmations_for_a_while) {
            CHECK(swaps(s, A, B) == 1 && swaps(s, B, A) == 1);
            CHECK(bad_events(s) == 0);
        } else {
            CHECK(s[A].count(B, Event::swap_failed) == 1 && swaps(s, A, B) == 0);
            CHECK(swaps(s, B, A) == 0);
            check_working(s, A, B);
            s.tap = nullptr;
            const Time failed = s[A].events.back().at;
            CHECK(s.run_until(2 * kTiming.swap_fallback, [&] { return swaps(s, A, B) == 1; }));
            CHECK(s.now - failed >= kTiming.swap_fallback && s.now - failed <= kTiming.swap_fallback + kSecond);
            s.run(100);
            CHECK(swaps(s, B, A) == 1);
        }
        check_working(s, A, B);
    }
}

// Closing and restarting at every moment of a session that opens, carries data and swaps its keys.

template <typename Act>
static bool life(Sim& s, std::size_t moment, Act act) {
    two(s);
    bool done = false;
    s.after_step = [&] {
        if (!done && s.arrived >= moment) {
            done = true;
            act();
        }
    };
    s.connect(A, B);
    s.run_until(kSecond, [&] { return done || s.both_open(A, B); });
    for (int i = 0; i < 8 && !done; ++i) {
        send_both_ways(s, A, B);
        if (i == 2) s.swap(A, B);
        s.run_until(3, [&] { return done; });
    }
    s.run_until(kSecond, [&] { return done; });
    s.after_step = nullptr;
    return done;
}

static void close_at_every_moment() {
    for (const Id closer : {A, B, C}) {  // C stands for both
        std::size_t moment = 1;
        for (bool done = true; done; ++moment) {
            g_scenario = format("close_at_every_moment: %d after frame %zu", static_cast<int>(closer), moment);
            Sim s(moment);
            bool b_has_answered = false;
            done = life(s, moment, [&] {
                b_has_answered = frames(s, B, Type::reply) > 0;
                if (closer != B) s.close(A, B);
                if (closer != A) s.close(B, A);
            });
            if (!done) break;
            s.run(100);
            // Before its Reply B has nothing to close, and the attempt of A goes on.
            if (closer != B || b_has_answered) CHECK(!s.open(A, B) && !s.open(B, A));
            const Id other = closer == A ? B : A;
            if (closer != C && s.undelivered(other, closer) > 0) {
                CHECK(s.run_until(2 * kSecond + kAttempt, [&] { return s.all_delivered(other, closer); }));
            }
            check_recovery(s);
        }
        CHECK(moment > 40);
    }
}

// Without its Close the other side has to find out by itself.
static void lost_close() {
    Sim s;
    two(s);
    s.open_session(A, B);
    s.tap = [](const Frame&) { return false; };
    s.close(A, B);
    s.tap = nullptr;
    CHECK(s.run_until(kTiming.ping + kRetries + kSecond, [&] { return !s.open(B, A); }));
    CHECK(s[B].count(A, Event::disconnected) == 1 && s[A].events.size() == 1);
    const std::size_t sent = s.air.size();
    s.run(120 * kSecond);
    CHECK(s.air.size() == sent);  // nothing is waiting, so nobody connects
    check_recovery(s);
}

static void restart_at_every_moment() {
    for (const Id who : {A, B, C}) {
        for (const Time off : {Time{0}, 3 * kSecond, 50 * kSecond}) {
            std::size_t moment = 1;
            for (bool done = true; done; moment += off ? 3 : 1) {
                g_scenario = format("restart_at_every_moment: %d after frame %zu, off for %zu ms",
                                    static_cast<int>(who), moment, std::size_t{off});
                Sim s(moment);
                done = life(s, moment, [&] {
                    if (who != B) s.power_off(A);
                    if (who != A) s.power_off(B);
                });
                if (!done) break;
                s.run(off);
                if (who != B) s.power_on(A);
                if (who != A) s.power_on(B);
                if (who == A && moment % 2) {
                    // The other side may still trust its session. A new one opens at once all the same.
                    s.connect(A, B);
                    CHECK(s.run_until(kAttempt, [&] { return s.open(A, B); }));
                }
                check_recovery(s);
            }
            CHECK(moment > 40);
        }
    }
}

// Every public function from inside every callback.
static void calls_from_callbacks() {
    enum class Action { close, close_and_connect, close_and_send, connect, swap, send };
    for (const Action action : {Action::close, Action::close_and_connect, Action::close_and_send, Action::connect,
                                Action::swap, Action::send}) {
        for (const Id who : {A, B}) {
            std::size_t moment = 0;
            for (bool done = true; done; ++moment) {
                g_scenario = format("calls_from_callbacks: %d by %c in callback %zu", static_cast<int>(action),
                                    static_cast<char>('A' + who), moment);
                Sim s(moment);
                two(s);
                s.faults.loss = 0.1;  // so that several messages wait for one and arrive in one call
                std::size_t callback = 0;
                done = false;
                const auto act = [&](Id peer) {
                    if (callback++ != moment) return;
                    done = true;
                    switch (action) {
                        case Action::close:
                            s.close(who, peer);
                            break;
                        case Action::close_and_connect:
                            s.close(who, peer);
                            s.connect(who, peer);
                            break;
                        case Action::close_and_send:
                            s.close(who, peer);
                            s.send(who, peer, Mode::datagram);
                            s.send(who, peer, Mode::reliable);
                            break;
                        case Action::connect:
                            s.connect(who, peer);
                            break;
                        case Action::swap:
                            s.swap(who, peer);
                            break;
                        case Action::send:
                            s.send(who, peer, Mode::datagram);
                            for (int i = 0; i < 40; ++i) s.send(who, peer, Mode::reliable, 1000);
                            break;
                    }
                };
                s[who].message_hook = act;
                s[who].event_hook = [&](Id peer, Event) { act(peer); };
                s.connect(A, B);
                s.run(kSecond / 2);
                for (int i = 0; i < 15; ++i) {
                    send_both_ways(s, A, B);
                    if (i == 5) s.swap(B, A);
                    s.run(4);
                }
                s.run(4 * kSecond);
                check_recovery(s);
            }
            CHECK(moment > 15);
        }
    }
}

// Peers that stop answering.

static void idle_session() {
    Sim s;
    two(s);
    s.open_session(A, B);
    const std::size_t opened = s.air.size();
    s.run(20 * kTiming.ping);
    CHECK(bad_events(s) == 0 && s.both_open(A, B));
    CHECK(s.air.size() - opened >= 2 * 18 && s.air.size() - opened <= 4 * 20);

    s.power_off(B);
    // Frames that someone makes up are no sign of life.
    Data forged = std::find_if(s.air.rbegin(), s.air.rend(), [](const Frame& f) { return f.from == B; })->data;
    forged[5] = 200;
    for (Time t = 1; t < 60; ++t) s.inject(B, A, forged, t * kSecond);
    CHECK(s.run_until(2 * kTiming.ping, [&] { return !s.open(A, B); }));
    const auto heard = std::find_if(s.air.rbegin(), s.air.rend(), [](const Frame& f) { return f.from == B; });
    const Time silence = s.now - heard->at;
    CHECK(silence >= kTiming.ping + kRetries && silence <= kTiming.ping + kRetries + 100);
    const std::size_t sent = s.air.size();
    s.run(300 * kSecond);
    CHECK(s.air.size() == sent && s[A].events.size() == 2);
}

// The peer dies after it has confirmed one of two messages.
static void peer_dies_while_messages_wait() {
    Sim s;
    two(s);
    s.open_session(A, B);
    s.send(A, B, Mode::reliable);
    s.run(100);
    int left = 1;
    s.tap = [&](const Frame& f) { return f.from == A || left-- > 0; };
    s.send(A, B, Mode::reliable);
    s.send(A, B, Mode::reliable);
    s.run(100);
    s.power_off(B);
    CHECK(s.run_until(2 * kResends, [&] { return !s.open(A, B); }));
    CHECK(s[A].events.back().event == Event::disconnected);
    s.power_on(B);
    check_recovery(s);
}

static void absent_peer() {
    Sim s;
    two(s);
    s.open_session(A, B);
    s.power_off(B);
    const Time start = s.now;
    std::size_t sent = s.air.size();
    CHECK(s.send(A, B, Mode::reliable) == Status::ok);
    CHECK(s.run_until(20 * kSecond, [&] { return !s.open(A, B); }));
    CHECK(s.now - start >= kResends && s.now - start <= kResends + 300);
    CHECK(s.air.size() - sent == 4);
    CHECK(s[A].count(B, Event::disconnected) == 1);

    // Five frames for each attempt, and longer and longer pauses.
    Time pause = kTiming.reconnect_min;
    for (std::size_t attempt = 1; attempt <= 9; ++attempt) {
        const Time ended = s.now;
        sent = s.air.size();
        CHECK(s.run_until(2 * kTiming.reconnect_max, [&] { return s.air.size() > sent; }));
        CHECK(s.now - ended >= pause && s.now - ended <= pause + 200);
        CHECK(s.run_until(kAttempt, [&] { return s[A].count(B, Event::connect_failed) == attempt; }));
        CHECK(s.air.size() - sent == 5);
        pause = std::min<Time>(2 * pause, kTiming.reconnect_max);
    }
    s.power_on(B);
    CHECK(s.run_until(kTiming.reconnect_max + kSecond, [&] { return s.both_open(A, B) && s.all_delivered(A, B); }));
    s.run(100);

    // The pauses start again after a success.
    s.power_off(B);
    s.send(A, B, Mode::reliable);
    CHECK(s.run_until(20 * kSecond, [&] { return !s.open(A, B); }));
    s.power_on(B);
    CHECK(s.run_until(2 * kSecond, [&] { return s.both_open(A, B); }));
    check_recovery(s);
}

// A datagram asks for a session but does not wait for it, and close() ends the attempts.
static void close_stops_attempts() {
    Sim s;
    two(s);
    s.power_off(B);
    CHECK(s.send(A, B, Mode::datagram) == Status::not_connected);
    s.run(kAttempt);
    CHECK(s.air.size() == 5 && s[A].count(B, Event::connect_failed) == 1);
    s.send(A, B, Mode::reliable);
    s.run(kAttempt);
    std::size_t unconfirmed = 0;
    s.close(A, B, &unconfirmed);
    CHECK(unconfirmed == 1);
    const std::size_t sent = s.air.size(), events = s[A].events.size();
    s.run(300 * kSecond);
    CHECK(s.air.size() == sent && s[A].events.size() == events);
    s.power_on(B);
    check_recovery(s);
}

// The peer closes while messages are on the way, which arrive once in the next session.
static void messages_survive_a_close() {
    for (int lost = 0; lost < 20; ++lost) {
        g_scenario = format("messages_survive_a_close: %d ACKs lost", lost);
        Sim s;
        two(s);
        s.open_session(A, B);
        int left = lost;
        s.tap = [&](const Frame& f) { return f.from == A || left-- <= 0 || type_of(f) != Type::record; };
        for (int i = 0; i < 20; ++i) s.send(A, B, Mode::reliable);
        s.run(1 + static_cast<Time>(lost) % 5);
        s.tap = nullptr;
        s.close(B, A);
        CHECK(s.run_until(3 * kSecond, [&] { return s.all_delivered(A, B); }));
        CHECK(s[A].count(B, Event::disconnected) == 0);
        check_recovery(s);
    }
}

// Several devices.

static void four_devices() {
    Sim s;
    for (int i = 0; i < 4; ++i) s.add();
    s.start();
    for (Id i = 0; i < 4; ++i) {
        for (Id j = 0; j < 4; ++j) {
            if (i != j) CHECK(s.connect(i, j) == Status::ok);
        }
    }
    s.run(kAttempt);
    for (Id i = 0; i < 4; ++i) {
        for (Id j = 0; j < 4; ++j) CHECK(i == j || s.open(i, j));
    }
    CHECK(bad_events(s) == 0);
    for (Id i = 0; i < 4; ++i) CHECK(s[i].events.size() == 3);

    // What happens between A and B is not the business of the others.
    s.run(kTiming.pending);
    s.swap(A, B);
    s.run(kSecond);
    s.close(B, A);
    s.run(kSecond);
    s.power_on(A);
    s.connect(A, B);
    s.run(kSecond);
    for (const Id i : {C, D}) CHECK(s[i].events.size() == 3);
    check_working(s, C, D);
    check_working(s, B, C);
    check_working(s, A, B);
    CHECK(s[D].count(A, Event::connected) == 1 && s[B].count(C, Event::connected) == 1);

    // Frames of one pair under the addresses of another.
    const std::vector<Frame> all = s.air;
    for (const Frame& f : all) {
        if (f.from == C) s.inject(B, f.to == B ? D : f.to, f.data);
        if (f.to == C) s.inject(f.from == D ? B : D, C, f.data);
    }
    s.run(kSecond);
    check_working(s, B, C);
    check_working(s, C, D);
    check_recovery(s);
}

// Recorded frames.

static void replay(Sim& s, const std::vector<Frame>& frames, Time every) {
    for (const Frame& f : frames) {
        s.inject(f.from, f.to, f.data);
        s.inject(f.to, f.from, f.data);
        if (every) s.run(every);
    }
    s.run(10);
}

static void recorded_frames() {
    Sim s;
    two(s);
    const auto live = [&] {
        s.open_session(A, B);
        load(s, 40, 10);
        s.swap(A, B);
        load(s, 40, 10);
    };
    // Nothing recorded opens, ends or changes a session, and no message arrives again.
    const auto check_replay = [&](const std::vector<Frame>& frames, Time every) {
        const Time start = s.now;
        const std::array events{s[A].events.size(), s[B].events.size()};
        const auto messages = s[B].messages.size() + s[A].messages.size();
        replay(s, frames, every);
        CHECK(s[A].events.size() == events[0] && s[B].events.size() == events[1]);
        CHECK(s[A].messages.size() + s[B].messages.size() == messages);
        CHECK(bad_events(s, start + 1) == 0);
    };

    live();
    std::vector<Frame> recorded = s.air;
    g_scenario = "recorded_frames: into the same session";
    check_replay(recorded, 0);
    check_working(s, A, B);
    s.close(A, B);
    s.run(10);
    const Time closed = s.now;
    recorded = s.air;
    g_scenario = "recorded_frames: after a close";
    check_replay(recorded, 0);
    check_replay(recorded, 1);
    CHECK(!s.open(A, B) && !s.open(B, A) && s.now < closed + kSecond);

    g_scenario = "recorded_frames: into the next session, with valid cookies";
    s.open_session(A, B);
    check_replay(recorded, 1);
    check_working(s, A, B);
    g_scenario = "recorded_frames: with old cookies";
    s.run(25 * kSecond);
    check_replay(recorded, 1);
    check_working(s, A, B);

    for (const Id who : {A, B}) {
        g_scenario = format("recorded_frames: after a restart of %d", static_cast<int>(who));
        s.power_on(who);
        check_replay(recorded, 1);
        CHECK(!s.open(who, 1 - who));
        s.connect(who, 1 - who);
        CHECK(s.run_until(kSecond, [&] { return s.both_open(A, B) && s.open(1 - who, who); }));
        s.run(100);
        check_replay(recorded, 1);
        check_working(s, A, B);
        recorded = s.air;
    }
    check_recovery(s);
}

// The honest handshake in the middle of a storm of recorded ones.
static void connect_during_replays() {
    for (const bool fresh_cookies : {false, true}) {
        for (Time offset = 0; offset < 12; ++offset) {
            g_scenario = format("connect_during_replays: %s cookies, offset %zu", fresh_cookies ? "valid" : "old",
                                std::size_t{offset});
            Sim s(offset + 1);
            two(s);
            s.open_session(A, B);
            s.send(A, B, Mode::reliable);
            s.run(20);
            const std::vector<Frame> recorded = s.air;
            if (!fresh_cookies) s.run(21 * kSecond);
            s.power_on(A);
            const auto storm = [&](Time duration) {
                for (Time t = 0; t < duration; t += 50) {
                    for (const Frame& f : recorded) s.inject(f.from, f.to, f.data);
                    s.run(50);
                }
            };
            storm(200);
            s.run(offset);
            const Time start = s.now;
            s.connect(A, B);
            // Old cookies cost nothing. Valid ones can at most cost some repeats of the same attempt.
            const Time allowed = fresh_cookies ? kRetries : kSecond;
            while (!s.open(A, B) && s.now - start < allowed) storm(50);
            CHECK(s.open(A, B));
            storm(kSecond);
            CHECK(s[A].count(B, Event::connect_failed) == 0);
            check_working(s, A, B);
            CHECK(bad_events(s) == 0);
        }
    }
}

// A Hello that B has never seen can take its slot, but only for two seconds.
static void held_back_hello() {
    Sim s;
    two(s);
    s.tap = [](const Frame& f) { return type_of(f) != Type::hello; };
    s.connect(A, B);
    s.run(10);
    std::vector<Frame> hello;
    for (const Frame& f : s.air) {
        if (type_of(f) == Type::hello) hello.push_back(f);
    }
    CHECK(hello.size() == 2);
    s.tap = nullptr;
    s.power_on(A);
    for (const Frame& f : hello) s.inject(A, B, f.data);
    s.run(10);
    CHECK(frames(s, B, Type::reply) == 2);
    s.connect(A, B);
    CHECK(s.run_until(kTiming.hold + 2 * kSecond, [&] { return s.both_open(A, B); }));
    CHECK(bad_events(s) == 0);
    check_working(s, A, B);
}

// Handshakes by hand, against one node.

static const std::vector<Data> kNothing;
static const std::vector<Data> kEmpty{Data{0}};
static std::vector<Data> ack(std::uint8_t cumulative, std::uint8_t bitmap = 0) {
    return {Data{4, cumulative, 0, 0, 0, bitmap, 0, 0, 0}};
}

// A is played by the test, B is a node.
static void played(Sim& s, Suite suite = {}) {
    two(s, suite);
    s.power_off(A);
}

static void by_hand() {
    for (const std::uint8_t suite :
         std::initializer_list<std::uint8_t>{0x11, 0x12, 0x13, 0x21, 0x22, 0x23, 0x31, 0x32, 0x33}) {
        g_scenario = format("by_hand 0x%02x", suite);
        Sim s;
        played(s, *decode_suite(suite));
        Played a{s, A, B};
        CHECK(a.shake_hands());
        CHECK(!s.open(B, A));
        CHECK(a.tell(Kind::ping) == kEmpty);
        CHECK(s.open(B, A));
    }

    Sim s;
    played(s);
    Played a{s, A, B};
    CHECK(a.shake_hands());
    // The Proof may carry data. Every first record gets an answer, then only a Ping does.
    const Data hello{'h', 'i'};
    CHECK(a.tell(Kind::datagram, hello) == kEmpty);
    CHECK(s[B].messages.size() == 1 && s[B].messages[0].data == hello);
    CHECK(a.tell(Kind::datagram, hello) == kNothing && s[B].messages.size() == 2);
    CHECK(a.tell(Kind::empty) == kNothing);
    CHECK(a.tell(Kind::ping) == kEmpty);
    const Data ping = a.hand.record(Kind::ping);
    CHECK(a.read(a.ask({ping, ping, ping})) == kEmpty);

    // Reliable messages wait for a Resume.
    const auto reliable = [](std::uint8_t number) { return Data{number, 0, 0, 0, 'r', number}; };
    const Data resume{1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0};
    CHECK(a.tell(Kind::reliable, reliable(1)) == kNothing);
    CHECK(a.tell(Kind::resume, resume) == ack(0));
    CHECK(a.tell(Kind::resume, resume) == ack(0));
    CHECK(a.tell(Kind::reliable, reliable(1)) == ack(1));
    CHECK(a.tell(Kind::reliable, reliable(1)) == ack(1));
    CHECK(a.tell(Kind::reliable, reliable(3)) == ack(1, 1));
    CHECK(a.tell(Kind::reliable, reliable(9)) == ack(1, 0b1000001));
    CHECK(a.tell(Kind::reliable, reliable(10)) == kNothing);
    CHECK(a.tell(Kind::resume, resume) == ack(1, 0b1000001));
    CHECK(s[B].messages.size() == 3);
    CHECK(a.tell(Kind::reliable, reliable(2)) == ack(3, 0b10000));
    CHECK(s[B].messages.size() == 5 && s[B].messages[4].data == (Data{'r', 3}));

    // What does not make sense is dropped, and the session goes on.
    const Data zero(4), many(12);
    CHECK(a.tell(8) == kNothing && a.tell(255) == kNothing);
    CHECK(a.tell(Kind::reliable) == kNothing && a.tell(Kind::reliable, zero) == kNothing);
    CHECK(a.tell(Kind::resume) == kNothing && a.tell(Kind::resume, many) == kNothing);
    CHECK(a.tell(Kind::ack) == kNothing && a.tell(Kind::ack, Data(8, 255)) == kNothing);
    for (std::uint8_t type = 0; type <= 6; ++type) {
        for (const std::size_t size :
             {std::size_t{0}, std::size_t{1}, std::size_t{6}, std::size_t{7}, kPieceSize + 6}) {
            Data inner(size, type);
            CHECK(a.tell(Kind::swap, inner) == kNothing);
        }
    }
    for (std::uint32_t i = 0; i < 100; ++i) {
        Data content(s.random.below(40));
        s.random.fill(content);
        const auto kind = static_cast<std::uint8_t>(s.random.below(256));
        if (kind == 1 || kind == 2 || kind == 3 || kind == 5 || kind == 7) continue;
        a.tell(kind, content);
    }
    CHECK(a.tell(Kind::ping) == kEmpty);

    // The window, and a forged record with a huge counter.
    a.hand.counter = 1000;
    CHECK(a.tell(Kind::ping) == kEmpty);
    Data forged = a.hand.record(Kind::ping);
    forged[12] = 1;
    CHECK(a.ask(forged).empty());
    a.hand.counter = 1000 - 64;
    CHECK(a.tell(Kind::ping) == kNothing);
    CHECK(a.tell(Kind::ping) == kEmpty);
    a.hand.counter = 1001;

    // A Key request for the sid of the open session.
    CHECK(a.ask(pieces(Type::key_request, a.hand.sid, a.hand.key_request())).empty());
    CHECK(s[B].events.size() == 1);
    CHECK(a.tell(Kind::close) == kNothing);
    CHECK(s[B].count(A, Event::closed) == 1);
    CHECK(a.tell(Kind::ping) == kNothing);
}

// B must neither send nor deliver anything before the Proof, and may not give up a session either.
static void proof_first() {
    Sim s;
    two(s);
    s.open_session(A, B);
    Played thief{s, A, B};  // knows only what A sends in clear
    CHECK(thief.get_cookie());
    CHECK(join(thief.say_hello(), Type::reply, thief.hand.sid).size() == 2224);
    Data guess = Data(30);
    guess[0] = 5;
    std::ranges::copy(thief.hand.sid, guess.begin() + 1);
    CHECK(thief.ask(guess).empty());
    check_working(s, A, B);
    s.run(2 * kTiming.pending);
    CHECK(bad_events(s) == 0 && s[A].events.size() == 1 && s[B].events.size() == 1);

    // A Close as the first record.
    s.power_off(A);
    Played a{s, A, B};
    CHECK(a.shake_hands());
    CHECK(s.open(B, A));
    a.tell(Kind::close);
    CHECK(!s.open(B, A));
    CHECK(a.tell(Kind::ping) == kNothing);

    // B has something to say, but not to someone who has proven nothing.
    Played unproven{s, A, B};
    CHECK(unproven.shake_hands());
    const std::size_t before = s.air.size();
    CHECK(s.send(B, A, Mode::datagram) == Status::not_connected);
    CHECK(s.send(B, A, Mode::reliable) == Status::ok);
    s.run(100);
    CHECK(frames(s, B, Type::record, before) == 0);

    // A Proof after 10 seconds is too late, even if B was too busy to run its timers.
    Sim u;
    played(u);
    Played late{u, A, B};
    CHECK(late.shake_hands());
    u[B].wake = kNever;
    u.run(kTiming.pending);
    CHECK(late.tell(Kind::ping) == kNothing && !u.open(B, A));

    // Another Hello under the sid of the open session, with the cookie that is still valid.
    Played in_time{u, A, B};
    CHECK(in_time.shake_hands() && in_time.tell(Kind::ping) == kEmpty);
    Played copy{u, A, B};
    copy.hand.sid = in_time.hand.sid;
    copy.hand.cookie = in_time.hand.cookie;
    CHECK(copy.say_hello().empty());
}

// The lower identity forgets the handshake that it has answered when it starts its own. The higher one gives up its own
// attempt, but only for a Proof.
static void one_side_gives_way() {
    std::array<bool, 2> seen{};
    for (std::uint64_t seed = 1; !seen[0] || !seen[1]; ++seed) {
        g_scenario = format("one_side_gives_way: seed %zu", std::size_t{seed});
        Sim s(seed);
        played(s);
        const bool lower = s.lower(A, B) == B;
        seen[lower] = true;
        Played a{s, A, B};
        CHECK(a.shake_hands());
        CHECK(s.connect(B, A) == Status::ok);
        CHECK(a.get_cookie() == !lower);
        const std::vector<Data> answers = a.tell(Kind::ping);
        CHECK(answers == (lower ? kNothing : kEmpty) && s.open(B, A) == !lower);
        s.run(kAttempt);
        CHECK(frames(s, B, Type::key_request) == (lower ? 5u : 1u));

        Sim t(seed);
        played(t);
        CHECK(t.connect(B, A) == Status::ok);
        Played copied{t, A, B};
        CHECK(copied.get_cookie() == !lower);
        CHECK(copied.say_hello().empty() == lower);
        t.run(kAttempt);
        CHECK(frames(t, B, Type::key_request) == 5);
    }
}

static void swap_by_hand() {
    Sim s;
    played(s);
    Played a{s, A, B};
    CHECK(a.shake_hands() && a.tell(Kind::ping) == kEmpty);

    // Sends a handshake message inside the session and returns the pieces that come back.
    const auto through = [&](HandMade& session, Type type, const Sid& sid, Bytes message) {
        std::vector<Data> sealed, answers;
        for (const Data& piece : pieces(type, sid, message)) sealed.push_back(session.record(Kind::swap, piece));
        for (const Data& f : a.ask(sealed)) {
            const auto plain = session.open(f);
            if (plain && (*plain)[0] == 6) answers.emplace_back(plain->begin() + 1, plain->end());
        }
        return answers;
    };
    const Data ek_b = s.identity_key(B).first;

    // Another suite, another identity, and the sid that is in use.
    HandMade weaker(s, {Strength::k768, Strength::k512}, a.key.first, ek_b);
    CHECK(through(a.hand, Type::key_request, weaker.sid, weaker.key_request()).empty());
    HandMade stranger(s, {}, ek_b, ek_b);
    CHECK(through(a.hand, Type::key_request, stranger.sid, stranger.key_request()).empty());
    HandMade next(s, {}, a.key.first, ek_b);
    CHECK(through(a.hand, Type::key_request, a.hand.sid, next.key_request()).empty());

    // A held-back older request does not count once a newer one has arrived.
    HandMade older(s, {}, a.key.first, ek_b);
    Data held = pieces(Type::key_request, older.sid, older.key_request())[0];
    held = a.hand.record(Kind::swap, held);
    const std::vector<Data> key_reply = through(a.hand, Type::key_request, next.sid, next.key_request());
    CHECK(next.read_key_reply(join(key_reply, Type::key_reply, next.sid)));
    CHECK(a.ask(held).empty());

    const std::vector<Data> reply = through(a.hand, Type::hello, next.sid, next.hello());
    CHECK(next.read_reply(join(reply, Type::reply, next.sid), a.key.second));
    CHECK(swaps(s, B, A) == 0);
    CHECK(a.tell(Kind::ping) == kEmpty);  // still the old session

    const auto tell_new = [&](Kind kind, Bytes content = {}) {
        std::vector<Data> out;
        for (const Data& f : a.ask(next.record(kind, content))) {
            const auto plain = next.open(f);
            CHECK(plain.has_value());
            out.push_back(*plain);
        }
        return out;
    };
    CHECK(tell_new(Kind::ping) == kEmpty);
    CHECK(swaps(s, B, A) == 1);
    const Time swapped = s.now;

    // In the new session: a Hello that names another suite, and one that comes back after its handshake has ended.
    HandMade fourth(s, {}, a.key.first, ek_b);
    CHECK(fourth.read_key_reply(
        join(through(next, Type::key_request, fourth.sid, fourth.key_request()), Type::key_reply, fourth.sid)));
    Data other = fourth.hello();
    other[0] = 0x33;
    CHECK(through(next, Type::hello, fourth.sid, other).empty());
    const std::vector<Data> stored = through(next, Type::hello, fourth.sid, fourth.hello());
    s.run(200);
    CHECK(stored.size() == 2 && through(next, Type::hello, fourth.sid, fourth.hello()) == stored);
    s.run(kTiming.pending);
    CHECK(through(next, Type::hello, fourth.sid, fourth.hello()).empty());

    // A swap has to be asked for in the current session.
    HandMade third(s, {}, a.key.first, ek_b);
    Data request = pieces(Type::key_request, third.sid, third.key_request())[0];
    CHECK(a.ask(a.hand.record(Kind::swap, request)).empty());

    // For 20 seconds the old one still receives, and its Pings are answered in the new one.
    const Data late{'l', 'a', 't', 'e'};
    std::vector<Data> answers = a.ask(a.hand.record(Kind::ping));
    CHECK(answers.size() == 1 && next.open(answers[0]) == Data{0});
    s.run(swapped + kTiming.overlap - kSecond - s.now);
    a.ask(a.hand.record(Kind::datagram, late));
    CHECK(s[B].messages.size() == 1 && s[B].messages[0].data == late);
    s.run(kSecond);
    a.ask(a.hand.record(Kind::datagram, late));
    CHECK(s[B].messages.size() == 1);
    CHECK(tell_new(Kind::datagram, late).empty() && s[B].messages.size() == 2);
    CHECK(bad_events(s) == 0);
}

static void cookies() {
    for (const auto [age, valid] : {std::pair{Time{9'900}, true}, std::pair{Time{20'100}, false}}) {
        g_scenario = format("cookies: %zu ms old", std::size_t{age});
        Sim s;
        played(s);
        s.run(s.random.below(10'000));
        Played a{s, A, B};
        CHECK(a.get_cookie());
        s.run(age);
        CHECK(a.read_reply(a.say_hello()) == valid);
    }

    // The Hello of another sid, and one after a restart of B.
    Sim s;
    played(s);
    Played a{s, A, B};
    CHECK(a.get_cookie());
    a.hand.sid = {9, 9, 9, 9};
    CHECK(a.say_hello().empty());
    Played before_restart{s, A, B};
    CHECK(before_restart.get_cookie());
    s.power_on(B);
    Played after_restart{s, A, B};
    CHECK(after_restart.get_cookie());  // B knows the key of A again
    CHECK(before_restart.say_hello().empty());

    // A cookie is good for one suite and one peer.
    Sim u;
    for (int i = 0; i < 3; ++i) u.add({}, kAllSessions);
    u.start();
    u.power_off(A);
    u.power_off(C);
    Played first{u, A, B}, other_peer{u, C, B};
    HandMade other_suite(u, {Strength::k768, Strength::k512}, first.key.first, u.identity_key(B).first);
    CHECK(first.get_cookie() && other_peer.get_cookie());
    other_peer.hand.sid = other_suite.sid = first.hand.sid;
    other_peer.hand.cookie = other_suite.cookie = first.hand.cookie;
    CHECK(other_peer.say_hello().empty());
    CHECK(first.ask(pieces(Type::hello, other_suite.sid, other_suite.hello())).empty());
    CHECK(first.read_reply(first.say_hello()));

    // Forged Key replies cannot spoil an attempt.
    for (std::size_t forgeries = 1; forgeries <= 3; ++forgeries) {
        g_scenario = format("cookies: %zu forged Key replies", forgeries);
        Sim t;
        two(t);
        t.tap = [&](const Frame& f) {
            if (type_of(f) != Type::key_reply) return true;
            Data forged = f.data;
            for (std::size_t i = 0; i < forgeries; ++i) {
                ++forged[6];
                t.inject(B, A, forged);  // these arrive first
            }
            return true;
        };
        t.connect(A, B);
        CHECK(t.run_until(kTiming.retry / 2, [&] { return t.both_open(A, B); }));  // no repeat was needed
        CHECK(bad_events(t) == 0);
    }

    // The forged one comes last and the Hello with the right cookie is lost.
    Sim v;
    two(v);
    bool lost = false;
    v.tap = [&](const Frame& f) {
        if (type_of(f) == Type::key_reply) {
            Data forged = f.data;
            ++forged[6];
            v.inject(B, A, forged, 50);
        }
        return type_of(f) != Type::hello || std::exchange(lost, true);
    };
    v.connect(A, B);
    CHECK(v.run_until(kRetries, [&] { return v.both_open(A, B); }));

    // A forged Key reply arrives and the real ones are lost, except for the last.
    for (std::size_t lost_replies = 1; lost_replies <= kTiming.retries; ++lost_replies) {
        g_scenario = format("cookies: a forged Key reply and %zu real ones lost", lost_replies);
        Sim t;
        two(t);
        std::size_t replies = 0;
        t.tap = [&](const Frame& f) {
            if (type_of(f) != Type::key_reply) return true;
            if (replies == 0) {
                Data forged = f.data;
                ++forged[6];
                t.inject(B, A, forged);
            }
            return ++replies > lost_replies;
        };
        t.connect(A, B);
        CHECK(t.run_until(kRetries, [&] { return t.both_open(A, B); }));
        CHECK(replies == lost_replies + 1 && bad_events(t) == 0);
        check_working(t, A, B);
    }

    // Many forged ones cause four more Hellos. The real cookie, which comes last, is in the first repeat.
    Sim w;
    two(w);
    w.tap = [&](const Frame& f) {
        if (type_of(f) == Type::key_reply && frames(w, B, Type::key_reply) == 1) {
            Data forged = f.data;
            for (int i = 0; i < 50; ++i) {
                ++forged[6];
                w.inject(B, A, forged);
            }
        }
        return true;
    };
    w.connect(A, B);
    w.run(kTiming.retry - 1);
    CHECK(frames(w, A, Type::hello) == 2 * 5 && !w.open(A, B));
    CHECK(w.run_until(kLatency * 6, [&] { return w.both_open(A, B); }));
    CHECK(frames(w, A, Type::hello) == 2 * 6 && bad_events(w) == 0);
}

// The stored Reply: always the same, at most every 200 ms, for 10 seconds.
static void repeated_hello() {
    Sim s;
    played(s);
    Played a{s, A, B};
    CHECK(a.get_cookie());
    std::size_t replies = a.say_hello(50).size();
    const Time start = s.now;
    while (s.now < start + kTiming.pending - kSecond) replies += a.say_hello(50).size();
    CHECK(replies % 2 == 0 && replies / 2 >= 30 && replies / 2 <= 50);  // different copies fail in the simulation
    s.run(2 * kSecond);
    a.take();
    while (s.now < start + 25 * kSecond) CHECK(a.say_hello(50).empty());
    s.run(kSecond);
    Played later{s, A, B};
    CHECK(later.shake_hands());

    // One that does not open leaves the pending handshake alone, even when its slot is free to take.
    s.run(kTiming.hold);
    Played wrong{s, A, B};
    wrong.hand.sid = later.hand.sid;
    CHECK(wrong.get_cookie());
    Data hello = wrong.hand.hello();
    hello[17] ^= 1;
    CHECK(wrong.ask(pieces(Type::hello, wrong.hand.sid, hello)).empty());
    CHECK(later.tell(Kind::ping) == kEmpty);
}

// A Hello with a valid tag, but keys that may not be used.
static void bad_temporary_keys() {
    for (const bool point : {false, true}) {
        g_scenario = format("bad_temporary_keys: %s", point ? "point" : "modulus");
        Sim s;
        played(s);
        Played a{s, A, B};
        a.hand.spoil = [&](Data& keys) {
            if (point) {
                std::fill(keys.end() - 32, keys.end(), std::uint8_t{0});
            } else {
                std::fill_n(keys.begin(), 3, std::uint8_t{255});
            }
        };
        CHECK(a.get_cookie() && a.say_hello().empty());
        Played good{s, A, B};
        CHECK(good.shake_hands() && good.tell(Kind::ping) == kEmpty);
    }
}

// Every way in which a session ends overwrites its keys before their memory is freed.
static void keys_are_wiped() {
    enum class End { close, peer_closes, pending, silence, restart, replaced };
    for (const End end : {End::close, End::peer_closes, End::pending, End::silence, End::restart, End::replaced}) {
        g_scenario = format("keys_are_wiped: %d", static_cast<int>(end));
        Sim s;
        played(s);
        Played a{s, A, B};
        CHECK(a.shake_hands());
        if (end != End::pending) CHECK(a.tell(Kind::ping) == kEmpty);
        g_freed = {.key = &a.hand.receive_key(), .blocks = 0, .found = false};
        if (end == End::close) s.close(B, A);
        if (end == End::peer_closes) a.tell(Kind::close);
        if (end == End::restart) s.power_off(B);
        if (end == End::replaced) {
            Played next{s, A, B};
            CHECK(next.shake_hands() && next.tell(Kind::ping) == kEmpty);
        }
        s.run(kTiming.ping + kRetries + kSecond);
        CHECK(g_freed.blocks > 0 && !g_freed.found);
        g_freed = {};
    }
}

// Floods.

static void hello_limits() {
    // Two Hellos per second and peer reach the decapsulation, right or wrong.
    Sim s;
    for (int i = 0; i < 6; ++i) s.add();
    s.start();
    const Id node = 5;
    for (Id i = 0; i < node; ++i) s.power_off(i);
    const auto wrong_hello = [&](Id from) {
        Played p{s, from, node};
        CHECK(p.get_cookie());
        Data hello = p.hand.hello();
        hello[17] ^= 1;  // the start of ct_B
        p.ask(pieces(Type::hello, p.hand.sid, hello));
    };
    Played late{s, A, node};
    CHECK(late.get_cookie());
    wrong_hello(A);
    wrong_hello(A);
    CHECK(late.say_hello().empty());
    s.run(kSecond);
    CHECK(late.read_reply(late.say_hello()));

    // Five for the device.
    s.run(kTiming.pending);
    for (const Id i : {B, B, C, C, D}) wrong_hello(i);
    Played other{s, 4, node};
    CHECK(other.get_cookie());
    CHECK(other.say_hello().empty());
    s.run(kSecond);
    CHECK(other.read_reply(other.say_hello()));

    // Four pending handshakes, each safe for two seconds. Then a new one takes the place of the oldest.
    s.run(2 * kTiming.pending);
    std::vector<std::unique_ptr<Played>> all;
    for (Id i = 0; i < node; ++i) all.push_back(std::make_unique<Played>(Played{s, i, node}));
    for (auto& p : all) CHECK(p->get_cookie());
    for (Id i = 0; i < 4; ++i) CHECK(all[i]->read_reply(all[i]->say_hello(300)));
    CHECK(all[4]->say_hello().empty());
    s.run(kTiming.hold - 4 * 300);
    CHECK(all[4]->read_reply(all[4]->say_hello()));
    CHECK(all[0]->tell(Kind::ping) == kNothing);
    for (Id i = 1; i < 5; ++i) CHECK(all[i]->tell(Kind::ping) == kEmpty);
    CHECK(!s.open(node, A) && s.open(node, B) && s.open(node, 4));
}

// A recorded Hello is recognised under another sid with a valid cookie too, and costs no public-key work.
static void recorded_hello_with_new_cookie() {
    Sim s;
    played(s);
    Played first{s, A, B};
    CHECK(first.shake_hands());
    s.run(kTiming.hold);
    for (int i = 0; i < 5; ++i) {
        Played copy{s, A, B};
        CHECK(copy.get_cookie());
        Data hello = first.hand.hello();
        std::ranges::copy(copy.hand.cookie, hello.begin() + 1);
        CHECK(copy.ask(pieces(Type::hello, copy.hand.sid, hello)).empty());
    }
    Played fresh{s, A, B};
    CHECK(fresh.shake_hands() && fresh.tell(Kind::ping) == kEmpty);

    // A repeat may carry a younger cookie than the first copy, and is recognised for as long as that one is valid.
    Sim t;
    played(t);
    t.run(8 * kSecond);
    Played repeated{t, A, B};
    CHECK(repeated.shake_hands());
    t.run(3 * kSecond);
    CHECK(repeated.get_cookie());
    CHECK(repeated.say_hello().size() == 2);
    t.run(29 * kSecond - t.now);
    CHECK(repeated.say_hello().empty());
}

// Someone sends new Hellos from public keys all the time, in the name of every device.
static void hello_flood() {
    Sim s;
    for (int i = 0; i < 6; ++i) s.add();
    s.start();
    const Id node = 5;
    s.open_session(A, node);
    const std::size_t before = s.air.size();
    const Time start = s.now;
    constexpr Time kFlood = 12 * kSecond;
    while (s.now < start + kFlood) {
        for (Id i = 0; i < node; ++i) {
            Played p{s, i, node};
            CHECK(p.get_cookie());
            for (const Data& f : pieces(Type::hello, p.hand.sid, p.hand.hello())) s.inject(i, node, f);
        }
        s.run(20);
        if (s.now - start > 5 * kSecond && s[A].count(node, Event::keys_swapped) == 0) {
            CHECK(s.swap(A, node) == Status::ok);  // neither the session nor its swap notices anything
            s.run(100);
            CHECK(s[A].count(node, Event::keys_swapped) == 1);
        }
        check_working(s, A, node);
    }
    std::map<Id, std::set<Sid>> answered;
    std::size_t total = 0;
    for (std::size_t i = before; i < s.air.size(); ++i) {
        const Frame& f = s.air[i];
        if (type_of(f) == Type::reply) total += answered[f.to].insert(sid_of(f)).second;
    }
    // A slot is safe for two seconds, so there is one new handshake for each slot in that time.
    const std::size_t rounds = (s.now - start) / kTiming.hold + 1;
    for (const auto& [peer, sids] : answered) CHECK(sids.size() <= rounds);
    CHECK(total >= 4 && total <= 4 * rounds);
    CHECK(bad_events(s) == 0 && s[node].events.size() == 2);

    // Afterwards an honest device needs one attempt.
    s.connect(B, node);
    CHECK(s.run_until(5 * kSecond, [&] { return s.both_open(B, node); }));
    CHECK(bad_events(s) == 0);
}

// Random runs.

class RandomRun {
public:
    explicit RandomRun(std::uint64_t seed) : s_(seed), r_(seed * 7919 + 1) {
        const std::size_t devices = r_.chance(0.7) ? 2 : 3;
        const auto strength = [&] { return static_cast<Strength>(1 + r_.below(3)); };
        const Strength identity = strength();
        for (std::size_t i = 0; i < devices; ++i) {
            Device& d = s_.add({identity, strength()}, kAllSessions);
            if (r_.chance(0.5)) d.config.timing.swap = static_cast<std::uint32_t>(20'000 + r_.below(100'000));
        }
        s_.start();
        for (Id i = 0; i < devices; ++i) {
            s_[i].message_hook = [this, i](Id peer) { in_callback(i, peer); };
            s_[i].event_hook = [this, i](Id peer, Event) { in_callback(i, peer); };
        }
    }

    void run() {
        for (std::uint64_t phases = 1 + r_.below(4); phases > 0; --phases) {
            choose_faults();
            const Time end = s_.now + 1000 + r_.below(r_.chance(0.3) ? 120'000 : 15'000);
            const Time pause = r_.chance(0.5) ? 20 : 1500;
            while (s_.now < end) {
                act();
                s_.run(r_.below(pause));
            }
        }
        careless_ = 0;
        check_recovery(s_);
    }

private:
    void choose_faults() {
        s_.faults = {};
        if (r_.chance(0.6)) s_.faults.loss = 0.5 * static_cast<double>(r_.below(100)) / 100;
        if (r_.chance(0.3)) s_.faults.repeat = 0.3;
        if (r_.chance(0.3)) s_.faults.corrupt = 0.05;
        if (r_.chance(0.3)) s_.faults.hold = 0.03;
        if (r_.chance(0.5)) s_.faults.delay = 1 + r_.below(r_.chance(0.5) ? 20 : 300);
        if (r_.chance(0.5)) s_.faults.late_poll = 1 + r_.below(50);
        careless_ = r_.chance(0.4) ? 0.03 : 0;
        attacks_ = r_.chance(0.5);
    }

    Id other(Id id) { return (id + 1 + r_.below(s_.size() - 1)) % s_.size(); }

    void act() {
        const Id id = r_.below(s_.size()), peer = other(id);
        const std::uint64_t what = r_.below(1000);
        if (what < 10) {
            s_.power_off(id);
            if (r_.chance(0.5)) s_.run(r_.below(30'000));
            s_.power_on(id);
        } else if (what < 200 && attacks_) {
            attack();
        } else {
            use(id, peer);
        }
    }

    void use(Id id, Id peer) {
        const std::uint64_t what = r_.below(100);
        if (what < 3) {
            s_.close(id, peer);
        } else if (what < 10) {
            s_.swap(id, peer);
        } else if (what < 15) {
            s_.connect(id, peer);
        } else {
            const std::size_t size = r_.chance(0.1) ? 1438 : 16 + r_.below(100);
            s_.send(id, peer, r_.chance(0.5) ? Mode::reliable : Mode::datagram, size);
        }
    }

    void in_callback(Id id, Id peer) {
        if (r_.chance(careless_)) use(id, r_.chance(0.8) ? peer : other(id));
    }

    void attack() {
        if (s_.air.empty()) return;
        const std::size_t recent = std::min<std::size_t>(s_.air.size(), r_.chance(0.5) ? 40 : s_.air.size());
        std::size_t at = s_.air.size() - 1 - r_.below(recent);
        for (std::uint64_t n = r_.chance(0.2) ? 30 : 1; n > 0 && at < s_.air.size(); --n, ++at) {
            const Frame f = s_.air[at];
            const bool elsewhere = r_.chance(0.1);
            const Id to = elsewhere ? r_.below(s_.size()) : f.to;
            const Id from = elsewhere ? other(to) : f.from;
            s_.inject(from, to, f.data, r_.below(30));
        }
    }

    Sim s_;
    Random r_;
    double careless_ = 0;
    bool attacks_ = false;
};

static void random_runs(std::uint64_t first, std::uint64_t count) {
    for (std::uint64_t seed = first; seed < first + count; ++seed) {
        g_scenario = format("random run with seed %zu", std::size_t{seed});
        RandomRun(seed).run();
    }
}

struct Case {
    const char* name;
    void (*run)();
};
#define CASE(function) \
    Case { #function, function }
static constexpr std::array kCases{CASE(statuses),
                                   CASE(queue_limits),
                                   CASE(every_suite),
                                   CASE(mixed_suites),
                                   CASE(refused_session_set),
                                   CASE(wrong_devices),
                                   CASE(connect_loses_frames),
                                   CASE(connect_loses_one_step),
                                   CASE(both_connect),
                                   CASE(swap_loses_frames),
                                   CASE(swap_twice),
                                   CASE(swap_sends_again),
                                   CASE(swap_by_itself),
                                   CASE(swap_fails),
                                   CASE(close_at_every_moment),
                                   CASE(lost_close),
                                   CASE(restart_at_every_moment),
                                   CASE(calls_from_callbacks),
                                   CASE(idle_session),
                                   CASE(peer_dies_while_messages_wait),
                                   CASE(absent_peer),
                                   CASE(close_stops_attempts),
                                   CASE(messages_survive_a_close),
                                   CASE(four_devices),
                                   CASE(recorded_frames),
                                   CASE(connect_during_replays),
                                   CASE(held_back_hello),
                                   CASE(by_hand),
                                   CASE(proof_first),
                                   CASE(one_side_gives_way),
                                   CASE(swap_by_hand),
                                   CASE(cookies),
                                   CASE(repeated_hello),
                                   CASE(bad_temporary_keys),
                                   CASE(keys_are_wiped),
                                   CASE(hello_limits),
                                   CASE(recorded_hello_with_new_cookie),
                                   CASE(hello_flood)};

int main(int argc, char** argv) {
    std::uint64_t count = 100, first = 1;
    if (argc > 1) {
        const char* end = argv[1] + std::strlen(argv[1]);
        if (std::from_chars(argv[1], end, count).ptr != end) {
            const auto found =
                std::ranges::find_if(kCases, [&](const Case& c) { return !std::strcmp(c.name, argv[1]); });
            if (found == kCases.end()) {
                std::fprintf(stderr, "no case with the name %s\n", argv[1]);
                return 1;
            }
            g_scenario = found->name;
            found->run();
            return 0;
        }
        if (argc > 2) std::from_chars(argv[2], argv[2] + std::strlen(argv[2]), first);
    }
    if (argc < 2) {
        for (const Case& c : kCases) {
            g_scenario = c.name;
            c.run();
        }
    }
    random_runs(first, count);
    return 0;
}
