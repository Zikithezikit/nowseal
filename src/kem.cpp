#include "crypto.hpp"
#include "mlkem.h"

namespace nowseal::kem {
namespace {

struct Functions {
    int (*keygen)(std::uint8_t* ek, std::uint8_t* dk, const std::uint8_t* seed);
    int (*check_ek)(const std::uint8_t* ek);
    int (*enc)(std::uint8_t* ct, std::uint8_t* secret, const std::uint8_t* ek, const std::uint8_t* coins);
    int (*dec)(std::uint8_t* secret, const std::uint8_t* ct, const std::uint8_t* dk);
};

#define NOWSEAL_FUNCTIONS(set)                                                                            \
    {nowseal_mlkem##set##_keypair_derand, nowseal_mlkem##set##_check_pk, nowseal_mlkem##set##_enc_derand, \
     nowseal_mlkem##set##_dec}

const Functions* functions(Strength s) {
    switch (s) {
#if NOWSEAL_MLKEM_512
        case Strength::k512: {
            static constexpr Functions f = NOWSEAL_FUNCTIONS(512);
            return &f;
        }
#endif
#if NOWSEAL_MLKEM_768
        case Strength::k768: {
            static constexpr Functions f = NOWSEAL_FUNCTIONS(768);
            return &f;
        }
#endif
#if NOWSEAL_MLKEM_1024
        case Strength::k1024: {
            static constexpr Functions f = NOWSEAL_FUNCTIONS(1024);
            return &f;
        }
#endif
        default:
            return nullptr;
    }
}

}  // namespace

bool supported(Strength s) { return functions(s) != nullptr; }

bool keygen(Strength s, Bytes seed, MutBytes ek, MutBytes dk) {
    const Functions* f = functions(s);
    return f && seed.size() == kSeedSize && ek.size() == ek_size(s) && dk.size() == dk_size(s) &&
           f->keygen(ek.data(), dk.data(), seed.data()) == 0;
}

bool check_ek(Strength s, Bytes ek) {
    const Functions* f = functions(s);
    return f && ek.size() == ek_size(s) && f->check_ek(ek.data()) == 0;
}

// mlkem-native checks ek here and the hash inside dk in dec, as FIPS 203 requires.
bool enc(Strength s, Bytes ek, Bytes coins, MutBytes ct, Key& secret) {
    const Functions* f = functions(s);
    return f && ek.size() == ek_size(s) && coins.size() == 32 && ct.size() == ct_size(s) &&
           f->enc(ct.data(), secret.data(), ek.data(), coins.data()) == 0;
}

bool dec(Strength s, Bytes dk, Bytes ct, Key& secret) {
    const Functions* f = functions(s);
    return f && dk.size() == dk_size(s) && ct.size() == ct_size(s) && f->dec(secret.data(), ct.data(), dk.data()) == 0;
}

}  // namespace nowseal::kem
