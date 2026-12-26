// Thin wrappers around libsodium and mlkem-native, plus HKDF and HMAC_DRBG built on libsodium's HMAC.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>

namespace nowseal {

using Bytes = std::span<const std::uint8_t>;
using MutBytes = std::span<std::uint8_t>;
using Hash = std::array<std::uint8_t, 32>;

void wipe(MutBytes data);
bool equal_ct(Bytes a, Bytes b);

// A 32-byte secret that wipes itself.
class Key : public std::array<std::uint8_t, 32> {
public:
    Key() { fill(0); }
    Key(const Key&) = default;
    Key& operator=(const Key&) = default;
    ~Key() { wipe(*this); }
};

inline constexpr std::size_t kTagSize = 16;

// Call once before anything else.
bool crypto_init();

Hash sha256(std::initializer_list<Bytes> parts);
Hash hmac_sha256(Bytes key, std::initializer_list<Bytes> parts);

// KDF of the specification: HKDF-SHA-256(salt = ck, input = secret, empty info, 64 bytes), split in two.
void kdf(Key& ck, Key& out, Bytes secret);

// ChaCha20-Poly1305, nonce = four zero bytes and n little-endian. out is kTagSize longer than the plaintext.
void seal(const Key& key, std::uint64_t n, Bytes ad, Bytes plaintext, MutBytes out);
[[nodiscard]] bool open(const Key& key, std::uint64_t n, Bytes ad, Bytes sealed, MutBytes out);

void x25519_public(const Key& secret, std::span<std::uint8_t, 32> out);
[[nodiscard]] bool x25519(const Key& secret, std::span<const std::uint8_t, 32> point, Key& out);  // false if all zero

// HMAC_DRBG with SHA-256, SP 800-90A.
class Drbg {
public:
    void instantiate(Bytes entropy_and_nonce, Bytes personalization);
    void reseed(Bytes entropy);
    void generate(MutBytes out);

private:
    void update(std::initializer_list<Bytes> data);
    Key k_, v_;
};

enum class Strength : std::uint8_t { k512 = 1, k768 = 2, k1024 = 3 };

namespace kem {
inline constexpr std::size_t kSeedSize = 64;  // d || z

constexpr std::size_t rank(Strength s) { return static_cast<std::size_t>(s) + 1; }
constexpr std::size_t ek_size(Strength s) { return 384 * rank(s) + 32; }
constexpr std::size_t dk_size(Strength s) { return 768 * rank(s) + 96; }
constexpr std::size_t ct_size(Strength s) { return s == Strength::k1024 ? 1568 : 320 * rank(s) + 128; }

bool supported(Strength s);  // compiled into this build
// All return false on a wrong length, a failed FIPS 203 input check, or no memory.
[[nodiscard]] bool keygen(Strength s, Bytes seed, MutBytes ek, MutBytes dk);
[[nodiscard]] bool check_ek(Strength s, Bytes ek);
[[nodiscard]] bool enc(Strength s, Bytes ek, Bytes coins, MutBytes ct, Key& secret);
[[nodiscard]] bool dec(Strength s, Bytes dk, Bytes ct, Key& secret);
}  // namespace kem

}  // namespace nowseal
