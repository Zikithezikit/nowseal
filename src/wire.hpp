// Byte layout of everything that goes on the air: suites, message pieces and record headers.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>

#include "crypto.hpp"
#include "node.hpp"

namespace nowseal {

enum class Type : std::uint8_t { key_request = 1, key_reply, hello, reply, record };
enum class Kind : std::uint8_t { empty, ping, datagram, reliable, ack, close, swap, resume };

using Sid = std::array<std::uint8_t, 4>;

inline constexpr std::size_t kMaxFrame = 1472;  // longest nowseal message in one Wi-Fi frame
inline constexpr std::size_t kCookieSize = 16;
inline constexpr std::size_t kPieceHeaderSize = 6;
inline constexpr std::size_t kPieceSize = 1436;
inline constexpr std::size_t kRecordHeaderSize = 13;
inline constexpr std::size_t kMaxPlaintext = kMaxFrame - kRecordHeaderSize - kTagSize;  // with the kind byte
inline constexpr std::size_t kMaxDatagram = kMaxPlaintext - 1;
inline constexpr std::size_t kMaxReliable = kMaxDatagram - 4;

inline constexpr std::uint64_t kNever = std::numeric_limits<std::uint64_t>::max();

std::uint8_t encode_suite(Suite suite);
std::optional<Suite> decode_suite(std::uint8_t byte);
std::optional<Kind> decode_kind(std::uint8_t byte);

// Length of a whole handshake message. A record has no fixed length and gives 0.
std::size_t message_size(Type type, Suite suite);
std::size_t part_count(std::size_t message_length);

// One part of a handshake message. The layout is the same in a clear frame and after the kind byte of a Swap record.
struct Piece {
    Type type;
    Sid sid;
    std::uint8_t part;
    Bytes data;
};

// Writes the header and the bytes of one part, at most kPieceHeaderSize + kPieceSize, and returns the length.
std::size_t write_piece(Type type, const Sid& sid, Bytes message, std::size_t part, MutBytes out);
std::optional<Piece> parse_piece(Bytes in);

struct Record {
    Sid sid;
    std::uint64_t counter;
    Bytes header;  // associated data of the seal
    Bytes sealed;
};

void write_record_header(const Sid& sid, std::uint64_t counter, std::span<std::uint8_t, kRecordHeaderSize> out);
std::optional<Record> parse_record(Bytes in);

// Heap memory of an exact size that is overwritten before it is freed. False if there was not enough memory.
class Buffer {
public:
    Buffer() = default;
    explicit Buffer(std::size_t size);
    explicit Buffer(Bytes content);
    Buffer(Buffer&& other) noexcept { swap(other); }
    Buffer& operator=(Buffer&& other) noexcept;
    ~Buffer();

    explicit operator bool() const { return data_ != nullptr; }
    std::size_t size() const { return size_; }
    MutBytes bytes() { return {data_.get(), size_}; }
    Bytes bytes() const { return {data_.get(), size_}; }

private:
    void swap(Buffer& other) noexcept;

    std::unique_ptr<std::uint8_t[]> data_;
    std::size_t size_ = 0;
};

// Puts the parts of one handshake message together. Use one for each message type and peer.
class Reassembly {
public:
    explicit Reassembly(std::uint32_t timeout) : timeout_(timeout) {}

    // Returns the whole message once the last missing part arrives, and is then free for the next one.
    // length is the size of the whole message, or 0 if the caller cannot know it. A piece without a known length only
    // joins a message that has already started, so a clear Key request or Hello has to start with part 0: the caller
    // reads the suite in it, checks what it can and passes message_size().
    Buffer add(const Piece& piece, std::size_t length, std::uint64_t now);

    // Frees an unfinished message that took too long. Returns the time to call again.
    std::uint64_t poll(std::uint64_t now);
    void clear() { *this = Reassembly(timeout_); }

private:
    std::uint32_t timeout_;
    Buffer message_;
    Sid sid_{};
    std::uint8_t missing_ = 0;  // one bit for each part
    std::uint64_t deadline_ = kNever;
};

}  // namespace nowseal
