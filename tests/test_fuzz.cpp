// Broken frames in every state of a session. Arguments: the number of rounds and the first seed.
#include <charconv>
#include <cstring>

#include "sim.hpp"

using namespace nowseal;
using namespace nowseal::sim;

static constexpr Id A = 0, B = 1, kStranger = 2;

static Data mutate(Random& r, const std::vector<Data>& corpus) {
    const auto any = [&]() -> const Data& { return corpus[r.below(corpus.size())]; };
    Data d = any();
    switch (r.below(9)) {
        case 0:  // only the first bytes are plausible
            d.resize(r.below(1501));
            r.fill(d);
            if (!d.empty()) d[0] = static_cast<std::uint8_t>(r.below(7));
            break;
        case 1:
            d.resize(r.below(d.size()));
            break;
        case 2:
            d.resize(d.size() + 1 + r.below(200), static_cast<std::uint8_t>(r.below(256)));
            break;
        case 3:  // the start of one frame and the end of another
        {
            const Data& other = any();
            const std::size_t cut = r.below(std::min(d.size(), other.size()) + 1);
            std::copy_n(other.begin(), cut, d.begin());
            break;
        }
        case 4:  // the sid of another frame
            if (const Data& other = any(); d.size() > 4 && other.size() > 4) {
                std::copy_n(other.begin() + 1, 4, d.begin() + 1);
            }
            break;
        case 5:  // type, sid, part, suite and the start of the cookie
            d[r.below(std::min<std::size_t>(d.size(), 14))] = static_cast<std::uint8_t>(r.below(256));
            break;
        case 6:
            d[r.below(d.size())] = r.chance(0.5) ? 0 : 255;
            break;
        case 7:
            break;  // a plain repeat
        default:
            for (std::uint64_t n = 1 + r.below(4); n > 0; --n) {
                d[r.below(d.size())] ^= static_cast<std::uint8_t>(1u << r.below(8));
            }
    }
    return d;
}

// Two nodes that connect, exchange messages and swap their keys, while someone sends broken frames.
static void outside(std::uint64_t seed) {
    g_scenario = format("broken frames from outside, seed %zu", std::size_t{seed});
    Sim s(seed);
    Random r(seed + 1'000'000);
    const Suite suite{static_cast<Strength>(1 + r.below(3)), static_cast<Strength>(1 + r.below(3))};
    s.add(suite);
    s.add(suite);
    s.start();

    std::vector<Data> corpus;
    const std::size_t moment = r.below(60);
    bool done = false;
    s.after_step = [&] {
        if (done || s.arrived < moment) return;
        done = true;
        for (const Frame& f : s.air) corpus.push_back(f.data);
        for (int i = 0; i < 40; ++i) {
            const Id to = r.below(2);
            const Id from = r.chance(0.9) ? 1 - to : kStranger;
            s.inject(from, to, mutate(r, corpus), r.below(20));
        }
    };
    s.connect(A, B);
    CHECK(s.run_until(kAttempt, [&] { return s.both_open(A, B); }));
    CHECK(s[A].count(B, Event::connect_failed) == 0);
    const std::array opened{s[A].events.size(), s[B].events.size()};
    for (int i = 0; i < 12; ++i) {
        for (const Mode mode : {Mode::datagram, Mode::reliable}) {
            CHECK(s.send(A, B, mode) == Status::ok);
            CHECK(s.send(B, A, mode) == Status::ok);
        }
        if (i == 3) {
            const Id who = r.below(2);
            CHECK(s.swap(who, 1 - who) == Status::ok);
        }
        s.run(3);
    }
    s.run(kSecond);
    CHECK(done);
    CHECK(s.accepted == s.delivered);
    CHECK(s[A].count(B, Event::keys_swapped) == 1 && s[B].count(A, Event::keys_swapped) == 1);
    s.run(kTiming.overlap + 2 * kTiming.ping);
    CHECK(s[A].events.size() == opened[0] + 1 && s[B].events.size() == opened[1] + 1);  // only the swap
}

// Broken content from a peer that has the keys.
static void inside(std::uint64_t seed) {
    g_scenario = format("broken content from a peer, seed %zu", std::size_t{seed});
    Sim s(seed);
    Random r(seed + 1'000'000);
    const Suite suite{static_cast<Strength>(1 + r.below(3)), static_cast<Strength>(1 + r.below(3))};
    s.add(suite);
    s.add(suite);
    s.start();
    s.power_off(A);
    Played a{s, A, B};
    CHECK(a.shake_hands());
    const std::vector<Data> answer{Data{0}};
    CHECK(a.tell(Kind::ping) == answer);

    HandMade next(s, suite, a.key.first, s.identity_key(B).first);
    std::vector<Data> corpus{Data{3, 1, 0, 0, 0, 'x'}, Data{4, 0, 0, 0, 0, 0, 0, 0, 0},
                             Data{7, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0}};
    const auto add = [&](Type type, Bytes message) {
        for (Data& piece : pieces(type, next.sid, message)) {
            piece.insert(piece.begin(), 6);
            corpus.push_back(std::move(piece));
        }
    };
    add(Type::key_request, next.key_request());
    add(Type::hello, next.hello());
    add(Type::key_reply, next.key_request());
    add(Type::reply, next.hello());
    for (int i = 0; i < 40; ++i) {
        Data content = mutate(r, corpus);
        if (content.empty() || content.size() > kMaxPlaintext || content[0] == 5) continue;
        s.inject(A, B, a.hand.record(content[0], Bytes(content).subspan(1)));
        if (r.chance(0.3)) s.run(r.below(300));
    }
    s.run(20);
    a.take();
    CHECK(a.tell(Kind::ping) == answer);
    CHECK(s[B].events.size() == 1);
    a.tell(Kind::close);
    CHECK(s[B].events.back().event == Event::closed);
}

int main(int argc, char** argv) {
    std::array<std::uint64_t, 2> arguments{300, 1};  // rounds, first seed
    for (int i = 1; i < argc && i <= 2; ++i) {
        const char* end = argv[i] + std::strlen(argv[i]);
        if (std::from_chars(argv[i], end, arguments[static_cast<std::size_t>(i) - 1]).ptr != end) return 1;
    }
    const auto [rounds, first] = arguments;
    for (std::uint64_t seed = first; seed < first + rounds; ++seed) {
        outside(seed);
        inside(seed);
    }
    return 0;
}
