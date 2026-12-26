#undef NDEBUG
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "bytes.hpp"
#include "crypto.hpp"
#include "mlkem_vectors.hpp"

using namespace nowseal;

namespace {

using Buffer = std::vector<std::uint8_t>;

Buffer hex(std::string_view text) {
    assert(text.size() % 2 == 0);
    Buffer out(text.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(std::stoi(std::string(text.substr(2 * i, 2)), nullptr, 16));
    }
    return out;
}

Bytes text(std::string_view s) { return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()}; }

Key key(std::string_view digits) {
    const Buffer bytes = hex(digits);
    Key out;
    assert(bytes.size() == out.size());
    std::ranges::copy(bytes, out.begin());
    return out;
}

bool same(Bytes a, Bytes b) { return std::ranges::equal(a, b); }

void test_equal_and_wipe() {
    Buffer a{1, 2, 3};
    assert(equal_ct(a, Buffer{1, 2, 3}));
    assert(!equal_ct(a, Buffer{1, 2, 4}));
    assert(!equal_ct(a, Buffer{1, 2}));
    wipe(a);
    assert((a == Buffer{0, 0, 0}));
}

// FIPS 180-2, appendix B.
void test_sha256() {
    assert(same(sha256({text("abc")}), hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")));
    const Buffer two_blocks = hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    assert(same(sha256({text("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")}), two_blocks));
    assert(same(sha256({text("abcdbcdecdef"), {}, text("defgefghfghighijhijkijkljklmklmnlmnomnopnopq")}), two_blocks));
}

// RFC 4231, test cases 1, 2 and 6.
void test_hmac() {
    assert(same(hmac_sha256(Buffer(20, 0x0b), {text("Hi There")}),
                hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")));
    assert(same(hmac_sha256(text("Jefe"), {text("what do ya want "), text("for nothing?")}),
                hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")));
    assert(same(hmac_sha256(Buffer(131, 0xaa), {text("Test Using Larger Than Block-Size Key - Hash Key First")}),
                hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")));
}

void test_kdf() {
    // RFC 5869, test case 3: an empty salt equals 32 zero bytes. The RFC gives the first 42 bytes.
    Key ck, out;
    kdf(ck, out, Buffer(22, 0x0b));
    const Buffer expected = hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
    assert(same(ck, Bytes(expected).first(32)));
    assert(same(Bytes(out).first(10), Bytes(expected).last(10)));

    // Computed with HKDF of the Python package cryptography.
    ck = key("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const Key secret = key("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    kdf(ck, out, secret);
    assert(ck == key("d5eb34767d7f47427020b9408c57fdc1b08caed41187c3df27665e048c6a781d"));
    assert(out == key("087486fc5220e9834d22f8b77e57cad7539106f6aac944ae3d2add70e141f2dd"));
}

// RFC 8439, appendix A.5. Its nonce has the form that nowseal uses.
void test_aead() {
    const Key k = key("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0");
    const std::uint64_t n = load_le64(std::array<std::uint8_t, 8>{1, 2, 3, 4, 5, 6, 7, 8});
    const Buffer ad = hex("f33388860000000000004e91");
    const Buffer plaintext =
        hex("496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f72206120"
            "6d6178696d756d206f6620736978206d6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
            "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d656e747320617420616e792074696d652e"
            "20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d4472616674732061732072"
            "65666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e20617320"
            "2fe2809c776f726b20696e2070726f67726573732e2fe2809d");
    const Buffer sealed =
        hex("64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e382d26b0"
            "bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
            "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c767b804d46a59b5216cde7a4e9"
            "9040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
            "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff77987130"
            "305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709b"
            "eead9d67890cbb22392336fea1851f38");

    Buffer out(sealed.size());
    seal(k, n, ad, plaintext, out);
    assert(out == sealed);

    Buffer opened(plaintext.size());
    assert(open(k, n, ad, sealed, opened));
    assert(opened == plaintext);

    assert(!open(k, n + 1, ad, sealed, opened));
    assert(!open(k, n, Bytes(ad).first(11), sealed, opened));
    for (std::size_t i : {std::size_t{0}, plaintext.size(), sealed.size() - 1}) {
        Buffer changed = sealed;
        changed[i] ^= 1;
        assert(!open(k, n, ad, changed, opened));
    }
    assert(!open(k, n, ad, Bytes(sealed).first(15), {}));
    assert(!open(k, n, ad, sealed, MutBytes(opened).first(opened.size() - 1)));

    Buffer empty(kTagSize);
    seal(k, 0, {}, {}, empty);
    assert(open(k, 0, {}, empty, {}));
}

// RFC 7748, sections 5.2 and 6.1.
void test_x25519() {
    Key out;
    assert(x25519(key("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                  key("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"), out));
    assert(out == key("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
    assert(x25519(key("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
                  key("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"), out));
    assert(out == key("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"));

    const Key a = key("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const Key b = key("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    Key public_a, public_b;
    x25519_public(a, public_a);
    x25519_public(b, public_b);
    assert(public_a == key("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    assert(public_b == key("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    assert(x25519(a, public_b, out));
    assert(out == key("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));

    // Points of small order give an all-zero result.
    Key point;
    assert(!x25519(a, point, out));
    point[0] = 1;
    assert(!x25519(a, point, out));
}

// The CAVS tests ask for the output twice and compare the second one.
void check_drbg(std::string_view entropy, std::string_view personalization, std::string_view reseed,
                std::string_view expected) {
    Drbg drbg;
    drbg.instantiate(hex(entropy), hex(personalization));
    if (!reseed.empty()) drbg.reseed(hex(reseed));
    Buffer out(expected.size() / 2);
    drbg.generate(out);
    drbg.generate(out);
    assert(out == hex(expected));
}

// NIST CAVS 14.3, HMAC_DRBG with SHA-256: "No Reseed (256+128,0,0) #0" and "PR False (256,0) #0".
void test_drbg() {
    check_drbg("ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488659ba96c601dc69fc902940805ec0ca8", "",
               "",
               "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89d54fbb978a15b5c443c9ec21036d2460"
               "b6f73ebad0dc2aba6e624abf07745bc107694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668"
               "961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8");
    check_drbg("fa0ee1fe39c7c390aa94159d0de97564342b591777f3e5f6a4ba2aea342ec840dd0820655cb2ffdb0da9e9310a67c9e5",
               "f2e58fe60a3afc59dad37595415ffd318ccf69d67780f6fa0797dc9aa43e144c",
               "e0629b6d7975ddfa96a399648740e60f1f9557dc58b3d7415f9ba9d4dbb501f6",
               "f92d4cf99a535b20222a52a68db04c5af6f5ffc7b66a473a37a256bd8d298f9b4aa4af7e8d181e02367903f93bdb744c"
               "6c2f3f3472626b40ce9bd6a70e7b8f93992a16a76fab6b5f162568e08ee6c3e804aefd952ddd3acb791c50f2ad69e9a0"
               "4028a06a9c01d3a62aca2aaf6efe69ed97a016213a2dd642b4886764072d9cbe");
}

// The coefficients of an encapsulation key are packed as 12-bit numbers.
void set_coefficient(Buffer& ek, std::size_t index, unsigned value) {
    std::uint8_t* pair = &ek[index / 2 * 3];
    if (index % 2 == 0) {
        pair[0] = static_cast<std::uint8_t>(value);
        pair[1] = static_cast<std::uint8_t>((pair[1] & 0xf0) | value >> 8);
    } else {
        pair[1] = static_cast<std::uint8_t>((pair[1] & 0x0f) | (value & 0x0f) << 4);
        pair[2] = static_cast<std::uint8_t>(value >> 4);
    }
}

void test_ek_check(Strength s, const Buffer& ek) {
    Buffer ct(kem::ct_size(s));
    Key secret;
    assert(kem::check_ek(s, ek));
    for (std::size_t index : {std::size_t{0}, std::size_t{1}, 256 * kem::rank(s) - 1}) {
        Buffer changed = ek;
        set_coefficient(changed, index, 3328);
        assert(kem::check_ek(s, changed));
        for (unsigned value : {3329u, 4095u}) {
            set_coefficient(changed, index, value);
            assert(!kem::check_ek(s, changed));
            assert(!kem::enc(s, changed, Buffer(32), ct, secret));
        }
    }
}

void test_lengths(Strength s) {
    Buffer seed(kem::kSeedSize, 7), coins(32, 9), ek(kem::ek_size(s)), dk(kem::dk_size(s)), ct(kem::ct_size(s));
    Key secret;
    assert(kem::keygen(s, seed, ek, dk));
    assert(kem::enc(s, ek, coins, ct, secret));
    for (std::size_t wrong : {std::size_t{0}, std::size_t{1}}) {
        const auto resized = [&](const Buffer& b) {
            Buffer out = b;
            wrong ? out.push_back(0) : out.pop_back();
            return out;
        };
        Buffer bad_ek = resized(ek), bad_dk = resized(dk), bad_ct = resized(ct);
        assert(!kem::keygen(s, resized(seed), ek, dk));
        assert(!kem::keygen(s, seed, bad_ek, dk));
        assert(!kem::keygen(s, seed, ek, bad_dk));
        assert(!kem::check_ek(s, bad_ek));
        assert(!kem::enc(s, bad_ek, coins, ct, secret));
        assert(!kem::enc(s, ek, resized(coins), ct, secret));
        assert(!kem::enc(s, ek, coins, bad_ct, secret));
        assert(!kem::dec(s, bad_dk, ct, secret));
        assert(!kem::dec(s, dk, bad_ct, secret));
    }
    assert(!kem::check_ek(s, {}));
}

void test_kem(const KemVectors& v) {
    const Strength s = v.strength;
    assert(kem::supported(s));

    Buffer ek(kem::ek_size(s)), dk(kem::dk_size(s)), ct(kem::ct_size(s));
    assert(kem::keygen(s, hex(v.keygen_seed), ek, dk));
    assert(same(sha256({ek}), hex(v.keygen_ek_hash)));
    assert(same(sha256({dk}), hex(v.keygen_dk_hash)));

    dk = hex(v.enc_dk);
    std::ranges::copy(Bytes(dk).subspan(384 * kem::rank(s), ek.size()), ek.begin());
    Key secret;
    assert(kem::enc(s, ek, hex(v.enc_coins), ct, secret));
    assert(same(sha256({ct}), hex(v.enc_ct_hash)));
    assert(secret == key(v.enc_secret));
    secret.fill(0);
    assert(kem::dec(s, dk, ct, secret));
    assert(secret == key(v.enc_secret));

    // Implicit rejection: a changed ciphertext gives another secret, not an error.
    ct.back() ^= 1;
    assert(kem::dec(s, dk, ct, secret));
    assert(secret != key(v.enc_secret));
    assert(kem::dec(s, hex(v.rejected_dk), hex(v.rejected_ct), secret));
    assert(secret == key(v.rejected_secret));

    dk[dk.size() - 64] ^= 1;  // the stored hash of ek
    assert(!kem::dec(s, dk, ct, secret));

    test_ek_check(s, ek);
    test_lengths(s);
}

}  // namespace

int main() {
    assert(crypto_init());
    test_equal_and_wipe();
    test_sha256();
    test_hmac();
    test_kdf();
    test_aead();
    test_x25519();
    test_drbg();
    for (const KemVectors& v : kKemVectors) test_kem(v);
    assert(!kem::supported(Strength{}));
}
