#undef NDEBUG
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <limits>
#include <random>
#include <set>

#include "replay_window.hpp"

using nowseal::ReplayWindow;

static void test_edges() {
    ReplayWindow w;
    assert(w.fresh(0) && w.fresh(1000));
    w.mark(0);
    assert(!w.fresh(0) && w.fresh(1));
    w.mark(63);
    assert(!w.fresh(0) && w.fresh(1) && !w.fresh(63));
    w.mark(64);
    assert(!w.fresh(0) && w.fresh(1));
    w.mark(65);
    assert(!w.fresh(1) && w.fresh(2));
    w.mark(2);
    assert(!w.fresh(2));
    w.mark(65 + 64);
    assert(!w.fresh(65) && w.fresh(66) && !w.fresh(129));

    constexpr auto last = std::numeric_limits<std::uint64_t>::max();
    w.mark(last);
    assert(!w.fresh(last) && w.fresh(last - 1) && w.fresh(last - 63) && !w.fresh(last - 64) && !w.fresh(66));
}

static void test_starts_anywhere() {
    ReplayWindow w;
    w.mark(500);
    assert(!w.fresh(500) && w.fresh(499) && w.fresh(437) && !w.fresh(436));
}

static void test_against_set() {
    for (unsigned seed = 0; seed < 200; ++seed) {
        std::mt19937 rng(seed);
        ReplayWindow w;
        std::set<std::uint64_t> seen;
        std::uint64_t middle = 0;
        for (int i = 0; i < 3000; ++i) {
            middle += rng() % (rng() % 50 == 0 ? 200 : 3);
            const std::uint64_t counter = middle + rng() % 100;
            const bool expected = !seen.contains(counter) && (seen.empty() || counter + 64 > *seen.rbegin());
            assert(w.fresh(counter) == expected);
            if (expected && rng() % 4 != 0) {  // sometimes the tag is wrong
                w.mark(counter);
                seen.insert(counter);
            }
        }
    }
}

int main() {
    test_edges();
    test_starts_anywhere();
    test_against_set();
}
