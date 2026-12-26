#undef NDEBUG
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <random>
#include <vector>

#include "wire.hpp"

using namespace nowseal;
using Data = std::vector<std::uint8_t>;

// Adds up the first bytes of each array that is given back.
static int g_freed_sum;

[[gnu::noinline]] void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
    return std::malloc(std::max<std::size_t>(size, 3));
}
[[gnu::noinline]] void operator delete[](void* p) noexcept {
    const auto* bytes = static_cast<const std::uint8_t*>(p);
    if (p != nullptr) g_freed_sum += bytes[0] + bytes[1] + bytes[2];
    std::free(p);
}
[[gnu::noinline]] void operator delete[](void* p, std::size_t) noexcept { operator delete[](p); }

static constexpr Sid kSid{0xa1, 0xb2, 0xc3, 0xd4};
static constexpr Type kHandshake[] = {Type::key_request, Type::key_reply, Type::hello, Type::reply};

static Data noise(std::mt19937& rng, std::size_t size) {
    Data data(size);
    for (auto& b : data) b = static_cast<std::uint8_t>(rng());
    return data;
}

static bool same(Bytes a, Bytes b) { return std::ranges::equal(a, b); }

static std::vector<Data> cut(Type type, const Sid& sid, Bytes message) {
    std::vector<Data> pieces;
    for (std::size_t p = 0; p < part_count(message.size()); ++p) {
        Data piece(kPieceHeaderSize + kPieceSize);
        piece.resize(write_piece(type, sid, message, p, piece));
        pieces.push_back(piece);
    }
    return pieces;
}

static void test_suites() {
    int valid = 0;
    for (unsigned b = 0; b < 256; ++b) {
        const auto suite = decode_suite(static_cast<std::uint8_t>(b));
        const bool expected = b / 16 >= 1 && b / 16 <= 3 && b % 16 >= 1 && b % 16 <= 3;
        assert(suite.has_value() == expected);
        if (suite) assert(encode_suite(*suite) == b), ++valid;
    }
    assert(valid == 9);
    assert(encode_suite({}) == 0x22);
    assert(encode_suite({Strength::k1024, Strength::k512}) == 0x31);
}

static void test_kinds() {
    for (unsigned b = 0; b < 256; ++b) assert(decode_kind(static_cast<std::uint8_t>(b)).has_value() == (b <= 7));
    assert(decode_kind(3) == Kind::reliable && decode_kind(7) == Kind::resume);
}

static void test_sizes() {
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
        const Suite suite = *decode_suite(row.suite);
        assert(message_size(Type::key_request, suite) == row.request);
        assert(message_size(Type::key_reply, suite) == row.key_reply);
        assert(message_size(Type::hello, suite) == row.hello);
        assert(message_size(Type::reply, suite) == row.reply);
        std::size_t frames = 0, bytes = 0;
        for (Type type : kHandshake) {
            frames += part_count(message_size(type, suite));
            bytes += message_size(type, suite);
        }
        assert(frames == row.frames);
        assert(bytes + frames * (28 + kPieceHeaderSize + 4) == row.on_air);
    }
    assert(kMaxDatagram == 1442 && kMaxReliable == 1438);
    assert(28 + kRecordHeaderSize + 1 + kPieceHeaderSize + kPieceSize + kTagSize == 1500);
}

static void test_piece_bytes() {
    std::mt19937 rng(1);
    const Data message = noise(rng, 3201);
    const auto pieces = cut(Type::hello, kSid, message);
    assert(pieces.size() == 3);
    assert(pieces[0].size() == 1442 && pieces[1].size() == 1442 && pieces[2].size() == 6 + 329);
    for (std::uint8_t p = 0; p < 3; ++p) {
        const std::uint8_t header[] = {0x03, 0xa1, 0xb2, 0xc3, 0xd4, p};
        assert(same(Bytes(pieces[p]).first(6), header));
        assert(same(Bytes(pieces[p]).subspan(6), Bytes(message).subspan(p * 1436u, pieces[p].size() - 6)));
        const auto parsed = parse_piece(pieces[p]);
        assert(parsed && parsed->type == Type::hello && parsed->sid == kSid && parsed->part == p);
        assert(same(parsed->data, Bytes(pieces[p]).subspan(6)));
    }
    assert(part_count(1436) == 1 && part_count(1437) == 2);
}

static void test_piece_limits() {
    Data piece(1443, 1);
    assert(!parse_piece(piece));
    assert(parse_piece(Bytes(piece).first(1442)));
    assert(parse_piece(Bytes(piece).first(7)));
    for (std::size_t n = 0; n < 7; ++n) assert(!parse_piece(Data(n, 1)));
    for (unsigned type = 0; type < 256; ++type) {
        piece[0] = static_cast<std::uint8_t>(type);
        assert(parse_piece(Bytes(piece).first(100)).has_value() == (type >= 1 && type <= 4));
    }
}

static void test_records() {
    Data frame(30, 0xee);
    write_record_header(kSid, 0x0102030405060708, std::span(frame).first<kRecordHeaderSize>());
    const std::uint8_t header[] = {0x05, 0xa1, 0xb2, 0xc3, 0xd4, 8, 7, 6, 5, 4, 3, 2, 1};
    assert(same(Bytes(frame).first(13), header));
    const auto record = parse_record(frame);
    assert(record && record->sid == kSid && record->counter == 0x0102030405060708);
    assert(same(record->header, header) && record->sealed.data() == frame.data() + 13 && record->sealed.size() == 17);

    assert(!parse_record(Bytes(frame).first(29)) && !parse_record({}));
    frame.resize(1473);
    assert(!parse_record(frame) && parse_record(Bytes(frame).first(1472)));
    frame[0] = 4;
    assert(!parse_record(Bytes(frame).first(100)));
}

static void test_parsers_with_noise() {
    std::mt19937 rng(2);
    for (int i = 0; i < 50000; ++i) {
        Data in = noise(rng, rng() % (i % 50 == 0 ? 1600 : 48));
        if (!in.empty()) in[0] = static_cast<std::uint8_t>(in[0] % 7);
        if (const auto p = parse_piece(in)) assert(p->data.data() + p->data.size() == in.data() + in.size());
        if (const auto r = parse_record(in)) assert(r->sealed.data() + r->sealed.size() == in.data() + in.size());
        Reassembly reassembly(200);
        if (const auto p = parse_piece(in)) reassembly.add(*p, 1 + rng() % 4000, 0);
    }
}

static void test_buffer() {
    assert(!Buffer());
    Buffer empty{Bytes{}};
    assert(empty && empty.size() == 0);
    const std::uint8_t content[] = {1, 2, 3};
    Buffer a{Bytes(content)};
    Buffer b = std::move(a);
    assert(!a && a.size() == 0 && same(b.bytes(), content));
    a = std::move(b);
    assert(!b && same(a.bytes(), content));
    a = {};
    assert(!a);

    // The content is overwritten before the memory is given back.
    g_freed_sum = 0;
    {
        Buffer secret{Bytes(content)};
    }
    assert(g_freed_sum == 0);
}

static void test_reassembly_every_suite() {
    std::mt19937 rng(3);
    for (unsigned b = 0; b < 256; ++b) {
        const auto suite = decode_suite(static_cast<std::uint8_t>(b));
        if (!suite) continue;
        for (Type type : kHandshake) {
            const Data message = noise(rng, message_size(type, *suite));
            const auto pieces = cut(type, kSid, message);
            Reassembly r(200);
            for (int round = 0; round < 6; ++round) {
                std::vector<std::size_t> order(pieces.size());
                for (std::size_t i = 0; i < order.size(); ++i) order[i] = i;
                std::ranges::shuffle(order, rng);
                Buffer done;
                for (std::size_t i = 0; i < order.size(); ++i) {
                    assert(!done);
                    done = r.add(*parse_piece(pieces[order[i]]), message.size(), 10);
                }
                assert(done && same(done.bytes(), message));
                assert(r.poll(10) == kNever);
            }
        }
    }
}

static void test_reassembly_rules() {
    std::mt19937 rng(4);
    const Data message = noise(rng, 3201), other = noise(rng, 3201);
    const auto pieces = cut(Type::hello, kSid, message);
    const auto forged = cut(Type::hello, kSid, other);
    const auto foreign = cut(Type::hello, Sid{9, 9, 9, 9}, other);
    const auto piece = [](const Data& d) { return *parse_piece(d); };
    Reassembly r(200);

    // Without a known length nothing starts.
    assert(!r.add(piece(pieces[1]), 0, 0) && r.poll(0) == kNever);

    assert(!r.add(piece(pieces[0]), 3201, 0) && r.poll(0) == 200);
    // Another part 0, another sid and a copy with different content change nothing, and time is not extended.
    assert(!r.add(piece(forged[0]), 3201, 50) && !r.add(piece(foreign[0]), 3201, 50));
    assert(!r.add(piece(foreign[1]), 0, 50));
    assert(!r.add(piece(pieces[1]), 0, 60) && !r.add(piece(forged[1]), 0, 70) && r.poll(100) == 200);
    // Wrong part number and wrong length.
    Data wrong = pieces[2];
    wrong[5] = 3;
    assert(!r.add(piece(wrong), 0, 80));
    wrong = pieces[2];
    wrong.push_back(0);
    assert(!r.add(piece(wrong), 0, 80));
    assert(!r.add(piece(Data(pieces[2].begin(), pieces[2].end() - 1)), 0, 80));
    const Buffer done = r.add(piece(pieces[2]), 0, 199);
    assert(done && same(done.bytes(), message));

    // Too late: the last part does not complete it, and the next part 0 starts again.
    r.add(piece(pieces[0]), 3201, 1000);
    r.add(piece(pieces[1]), 0, 1100);
    assert(!r.add(piece(pieces[2]), 0, 1200) && r.poll(1200) == kNever);
    assert(!r.add(piece(foreign[0]), 3201, 1200) && r.poll(1399) == 1400 && r.poll(1400) == kNever);

    // A bad first piece does not reserve the buffer.
    assert(!r.add(piece(pieces[0]), 100, 2000) && r.poll(2000) == kNever);

    r.add(piece(pieces[0]), 3201, 3000);
    r.clear();
    assert(r.poll(3000) == kNever && !r.add(piece(pieces[1]), 0, 3000));
}

int main() {
    test_suites();
    test_kinds();
    test_sizes();
    test_piece_bytes();
    test_piece_limits();
    test_records();
    test_parsers_with_noise();
    test_buffer();
    test_reassembly_every_suite();
    test_reassembly_rules();
}
