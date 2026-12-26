#include "wire.hpp"

#include <algorithm>
#include <new>
#include <utility>

#include "bytes.hpp"

namespace nowseal {

namespace {

bool valid_strength(int value) { return value >= 1 && value <= 3; }

std::size_t piece_length(std::size_t message_length, std::size_t part) {
    return std::min(kPieceSize, message_length - part * kPieceSize);
}

}  // namespace

std::uint8_t encode_suite(Suite suite) {
    return static_cast<std::uint8_t>(static_cast<int>(suite.identity) * 16 + static_cast<int>(suite.session));
}

std::optional<Suite> decode_suite(std::uint8_t byte) {
    if (!valid_strength(byte >> 4) || !valid_strength(byte & 15)) return std::nullopt;
    return Suite{static_cast<Strength>(byte >> 4), static_cast<Strength>(byte & 15)};
}

std::optional<Kind> decode_kind(std::uint8_t byte) {
    if (byte > static_cast<std::uint8_t>(Kind::resume)) return std::nullopt;
    return static_cast<Kind>(byte);
}

std::size_t message_size(Type type, Suite suite) {
    constexpr std::size_t kPoint = 32;
    switch (type) {
        case Type::key_request:
            return 1 + kem::ek_size(suite.identity);
        case Type::key_reply:
            return kCookieSize + kem::ek_size(suite.identity);
        case Type::hello:
            return 1 + kCookieSize + kem::ct_size(suite.identity) + kem::ek_size(suite.session) + kPoint + kTagSize;
        case Type::reply:
            return kem::ct_size(suite.session) + kPoint + kem::ct_size(suite.identity) + kTagSize;
        case Type::record:
            break;
    }
    return 0;
}

std::size_t part_count(std::size_t message_length) { return (message_length + kPieceSize - 1) / kPieceSize; }

std::size_t write_piece(Type type, const Sid& sid, Bytes message, std::size_t part, MutBytes out) {
    const Bytes data = message.subspan(part * kPieceSize, piece_length(message.size(), part));
    out[0] = static_cast<std::uint8_t>(type);
    std::ranges::copy(sid, out.subspan(1).begin());
    out[5] = static_cast<std::uint8_t>(part);
    std::ranges::copy(data, out.subspan(kPieceHeaderSize).begin());
    return kPieceHeaderSize + data.size();
}

std::optional<Piece> parse_piece(Bytes in) {
    if (in.size() <= kPieceHeaderSize || in.size() > kPieceHeaderSize + kPieceSize) return std::nullopt;
    const auto type = static_cast<Type>(in[0]);
    if (type < Type::key_request || type > Type::reply) return std::nullopt;
    Piece piece{type, {}, in[5], in.subspan(kPieceHeaderSize)};
    std::ranges::copy(in.subspan<1, 4>(), piece.sid.begin());
    return piece;
}

void write_record_header(const Sid& sid, std::uint64_t counter, std::span<std::uint8_t, kRecordHeaderSize> out) {
    out[0] = static_cast<std::uint8_t>(Type::record);
    std::ranges::copy(sid, out.subspan<1, 4>().begin());
    store_le64(out.subspan<5, 8>(), counter);
}

std::optional<Record> parse_record(Bytes in) {
    if (in.size() < kRecordHeaderSize + 1 + kTagSize || in.size() > kMaxFrame) return std::nullopt;
    if (in[0] != static_cast<std::uint8_t>(Type::record)) return std::nullopt;
    Record record{{}, load_le64(in.subspan<5, 8>()), in.first(kRecordHeaderSize), in.subspan(kRecordHeaderSize)};
    std::ranges::copy(in.subspan<1, 4>(), record.sid.begin());
    return record;
}

Buffer::Buffer(std::size_t size) : data_(new (std::nothrow) std::uint8_t[size]) {
    if (data_) size_ = size;
}

Buffer::Buffer(Bytes content) : Buffer(content.size()) {
    if (data_) std::ranges::copy(content, data_.get());
}

Buffer& Buffer::operator=(Buffer&& other) noexcept {
    Buffer old(std::move(other));
    swap(old);
    return *this;
}

Buffer::~Buffer() {
    // volatile, because the compiler may remove writes to memory that is about to be freed.
    volatile std::uint8_t* data = data_.get();
    for (std::size_t i = 0; i < size_; ++i) data[i] = 0;
}

void Buffer::swap(Buffer& other) noexcept {
    std::swap(data_, other.data_);
    std::swap(size_, other.size_);
}

Buffer Reassembly::add(const Piece& piece, std::size_t length, std::uint64_t now) {
    poll(now);
    const bool started = static_cast<bool>(message_);
    if (!started && length == 0) return {};
    if (started && piece.sid != sid_) return {};

    const std::size_t total = started ? message_.size() : length;
    if (piece.part >= part_count(total) || piece.data.size() != piece_length(total, piece.part)) return {};
    if (!started) {
        message_ = Buffer(length);
        if (!message_) return {};
        sid_ = piece.sid;
        missing_ = static_cast<std::uint8_t>((1u << part_count(length)) - 1);
        deadline_ = now + timeout_;
    }

    const unsigned bit = 1u << piece.part;
    if (!(missing_ & bit)) return {};
    std::ranges::copy(piece.data, message_.bytes().subspan(piece.part * kPieceSize).begin());
    missing_ = static_cast<std::uint8_t>(missing_ & ~bit);
    if (missing_) return {};
    Buffer done = std::move(message_);
    clear();
    return done;
}

std::uint64_t Reassembly::poll(std::uint64_t now) {
    if (now >= deadline_) clear();
    return deadline_;
}

}  // namespace nowseal
