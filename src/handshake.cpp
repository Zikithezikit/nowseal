#include "handshake.hpp"

#include <algorithm>
#include <string_view>

namespace nowseal {
namespace {

constexpr std::uint8_t kVersion = 1;
constexpr std::size_t kPointSize = 32;

Bytes text(std::string_view s) { return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()}; }

Bytes digits(Strength s) { return text(s == Strength::k512 ? "512" : s == Strength::k768 ? "768" : "1024"); }

// suite || cookie || ct_B || c1, where c1 seals ek_e || X_A
struct HelloParts {
    HelloParts(Suite suite, MutBytes hello)
        : ct_b(hello.subspan(1 + kCookieSize, kem::ct_size(suite.identity))),
          sealed(hello.subspan(1 + kCookieSize + ct_b.size())),
          plain(sealed.first(sealed.size() - kTagSize)),
          ek_e(plain.first(kem::ek_size(suite.session))),
          x_a(plain.last<kPointSize>()) {}

    MutBytes ct_b, sealed, plain, ek_e;
    std::span<std::uint8_t, kPointSize> x_a;
};

// ct_e || X_B || c2, where c2 seals ct_A
struct ReplyParts {
    ReplyParts(Suite suite, MutBytes reply)
        : ct_e(reply.first(kem::ct_size(suite.session))),
          x_b(reply.subspan(ct_e.size()).first<kPointSize>()),
          sealed(reply.subspan(ct_e.size() + kPointSize)),
          ct_a(sealed.first(sealed.size() - kTagSize)) {}

    MutBytes ct_e;
    std::span<std::uint8_t, kPointSize> x_b;
    MutBytes sealed, ct_a;
};

}  // namespace

Transcript::Transcript(Suite suite, const Sid& sid, Bytes ek_a, Bytes ek_b)
    : h_(sha256({text("nowseal_pqKK_X25519_ID-MLKEM"), digits(suite.identity), text("_SE-MLKEM"), digits(suite.session),
                 text("_ChaChaPoly_SHA256")})) {
    std::ranges::copy(h_, ck_.begin());
    const std::uint8_t suite_byte = encode_suite(suite);
    for (Bytes data : {Bytes(&kVersion, 1), Bytes(&suite_byte, 1), Bytes(sid), ek_a, ek_b}) absorb(data);
}

Key Transcript::mix(Bytes secret) {
    Key out;
    kdf(ck_, out, secret);
    return out;
}

TrafficKeys Transcript::finish(Bytes secret) {
    TrafficKeys keys;
    kdf(ck_, keys.from_responder, secret);
    keys.from_initiator = ck_;
    return keys;
}

bool Initiator::start(Suite suite, const Sid& sid, Bytes ek_a, Bytes ek_b, Drbg& random, MutBytes hello) {
    suite_ = suite;
    transcript_ = Transcript(suite, sid, ek_a, ek_b);
    hello[0] = encode_suite(suite);
    const HelloParts parts(suite, hello);

    Key coins, k_b;
    random.generate(coins);
    if (!kem::enc(suite.identity, ek_b, coins, parts.ct_b, k_b)) return false;
    transcript_.absorb(parts.ct_b);
    const Key k0 = transcript_.mix(k_b);

    Buffer seed(kem::kSeedSize);
    dk_e_ = Buffer(kem::dk_size(suite.session));
    if (!seed || !dk_e_) return false;
    random.generate(seed.bytes());
    if (!kem::keygen(suite.session, seed.bytes(), parts.ek_e, dk_e_.bytes())) return false;
    random.generate(x_a_);
    x25519_public(x_a_, parts.x_a);

    seal(k0, 0, transcript_.hash(), parts.plain, parts.sealed);
    transcript_.absorb(parts.sealed);
    return true;
}

bool Initiator::finish(MutBytes reply, Bytes dk_a, TrafficKeys& keys) const {
    const ReplyParts parts(suite_, reply);
    Transcript transcript = transcript_;

    Key secret;
    if (!kem::dec(suite_.session, dk_e_.bytes(), parts.ct_e, secret)) return false;
    transcript.absorb(parts.ct_e);
    transcript.mix(secret);
    transcript.absorb(parts.x_b);
    if (!x25519(x_a_, parts.x_b, secret)) return false;
    const Key k1 = transcript.mix(secret);

    if (!open(k1, 0, transcript.hash(), parts.sealed, parts.ct_a)) return false;
    if (!kem::dec(suite_.identity, dk_a, parts.ct_a, secret)) return false;
    keys = transcript.finish(secret);
    return true;
}

bool respond(const Sid& sid, Bytes ek_a, Bytes ek_b, Bytes dk_b, MutBytes hello, Drbg& random, MutBytes reply,
             TrafficKeys& keys) {
    const auto suite = decode_suite(hello[0]);
    if (!suite) return false;
    const HelloParts in(*suite, hello);
    Transcript transcript(*suite, sid, ek_a, ek_b);

    Key secret;
    if (!kem::dec(suite->identity, dk_b, in.ct_b, secret)) return false;
    transcript.absorb(in.ct_b);
    const Key k0 = transcript.mix(secret);
    const Hash h = transcript.hash();
    transcript.absorb(in.sealed);  // now, because opening overwrites it
    if (!open(k0, 0, h, in.sealed, in.plain)) return false;

    const ReplyParts out(*suite, reply);
    Key coins;
    random.generate(coins);
    if (!kem::enc(suite->session, in.ek_e, coins, out.ct_e, secret)) return false;  // also checks ek_e
    transcript.absorb(out.ct_e);
    transcript.mix(secret);

    Key x_b;
    random.generate(x_b);
    x25519_public(x_b, out.x_b);
    transcript.absorb(out.x_b);
    if (!x25519(x_b, in.x_a, secret)) return false;
    const Key k1 = transcript.mix(secret);

    random.generate(coins);
    if (!kem::enc(suite->identity, ek_a, coins, out.ct_a, secret)) return false;
    seal(k1, 0, transcript.hash(), out.ct_a, out.sealed);
    keys = transcript.finish(secret);
    return true;
}

}  // namespace nowseal
