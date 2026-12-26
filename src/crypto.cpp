#include "crypto.hpp"

#include <sodium.h>

#include <algorithm>
#include <cassert>

#include "bytes.hpp"

namespace nowseal {
namespace {

class Hmac {
public:
    explicit Hmac(Bytes key) { crypto_auth_hmacsha256_init(&state_, key.data(), key.size()); }
    ~Hmac() { sodium_memzero(&state_, sizeof state_); }
    Hmac(const Hmac&) = delete;
    Hmac& operator=(const Hmac&) = delete;

    void add(Bytes data) { crypto_auth_hmacsha256_update(&state_, data.data(), data.size()); }
    void finish(std::span<std::uint8_t, 32> out) { crypto_auth_hmacsha256_final(&state_, out.data()); }

private:
    crypto_auth_hmacsha256_state state_;
};

using Nonce = std::array<std::uint8_t, crypto_aead_chacha20poly1305_ietf_NPUBBYTES>;

Nonce make_nonce(std::uint64_t n) {
    Nonce nonce{};
    store_le64(std::span(nonce).last<8>(), n);
    return nonce;
}

}  // namespace

void wipe(MutBytes data) { sodium_memzero(data.data(), data.size()); }

bool equal_ct(Bytes a, Bytes b) { return a.size() == b.size() && sodium_memcmp(a.data(), b.data(), a.size()) == 0; }

bool crypto_init() { return sodium_init() >= 0; }

Hash sha256(std::initializer_list<Bytes> parts) {
    crypto_hash_sha256_state state;
    crypto_hash_sha256_init(&state);
    for (Bytes part : parts) crypto_hash_sha256_update(&state, part.data(), part.size());
    Hash hash;
    crypto_hash_sha256_final(&state, hash.data());
    return hash;
}

Hash hmac_sha256(Bytes key, std::initializer_list<Bytes> parts) {
    Hmac mac(key);
    for (Bytes part : parts) mac.add(part);
    Hash hash;
    mac.finish(hash);
    return hash;
}

void kdf(Key& ck, Key& out, Bytes secret) {
    static constexpr std::uint8_t kFirst[] = {1}, kSecond[] = {2};
    Key prk;
    Hmac extract(ck);
    extract.add(secret);
    extract.finish(prk);

    Hmac first(prk);
    first.add(kFirst);
    first.finish(ck);

    Hmac second(prk);
    second.add(ck);
    second.add(kSecond);
    second.finish(out);
}

void seal(const Key& key, std::uint64_t n, Bytes ad, Bytes plaintext, MutBytes out) {
    assert(out.size() == plaintext.size() + kTagSize);
    const Nonce nonce = make_nonce(n);
    crypto_aead_chacha20poly1305_ietf_encrypt(out.data(), nullptr, plaintext.data(), plaintext.size(), ad.data(),
                                              ad.size(), nullptr, nonce.data(), key.data());
}

bool open(const Key& key, std::uint64_t n, Bytes ad, Bytes sealed, MutBytes out) {
    if (sealed.size() < kTagSize || out.size() != sealed.size() - kTagSize) return false;
    const Nonce nonce = make_nonce(n);
    return crypto_aead_chacha20poly1305_ietf_decrypt(out.data(), nullptr, nullptr, sealed.data(), sealed.size(),
                                                     ad.data(), ad.size(), nonce.data(), key.data()) == 0;
}

void x25519_public(const Key& secret, std::span<std::uint8_t, 32> out) {
    crypto_scalarmult_curve25519_base(out.data(), secret.data());
}

bool x25519(const Key& secret, std::span<const std::uint8_t, 32> point, Key& out) {
    return crypto_scalarmult_curve25519(out.data(), secret.data(), point.data()) == 0;
}

void Drbg::instantiate(Bytes entropy_and_nonce, Bytes personalization) {
    k_.fill(0);
    v_.fill(1);
    update({entropy_and_nonce, personalization});
}

void Drbg::reseed(Bytes entropy) { update({entropy}); }

void Drbg::generate(MutBytes out) {
    while (!out.empty()) {
        Hmac mac(k_);
        mac.add(v_);
        mac.finish(v_);
        const std::size_t size = std::min(out.size(), v_.size());
        std::copy_n(v_.begin(), size, out.begin());
        out = out.subspan(size);
    }
    update({});
}

// SP 800-90A, 10.1.2.2. The second round is only for new data.
void Drbg::update(std::initializer_list<Bytes> data) {
    for (std::uint8_t round = 0; round < (data.size() == 0 ? 1 : 2); ++round) {
        Hmac key(k_);
        key.add(v_);
        key.add({&round, 1});
        for (Bytes part : data) key.add(part);
        key.finish(k_);

        Hmac value(k_);
        value.add(v_);
        value.finish(v_);
    }
}

}  // namespace nowseal
