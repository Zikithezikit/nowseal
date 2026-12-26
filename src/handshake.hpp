// The cryptography of one handshake. A is the initiator, B the responder. Timers and frames are in node.cpp.
#pragma once

#include "crypto.hpp"
#include "wire.hpp"

namespace nowseal {

struct TrafficKeys {
    Key from_initiator, from_responder;
};

// The transcript hash h and the chaining key ck, which both sides compute in the same order.
class Transcript {
public:
    Transcript() = default;
    Transcript(Suite suite, const Sid& sid, Bytes ek_a, Bytes ek_b);

    void absorb(Bytes data) { h_ = sha256({h_, data}); }
    Key mix(Bytes secret);
    TrafficKeys finish(Bytes secret);
    const Hash& hash() const { return h_; }

private:
    Key ck_;
    Hash h_{};
};

// What A remembers between the Hello and the Reply.
class Initiator {
public:
    // Writes the whole Hello, but leaves the 16 bytes of the cookie alone. False on a bad key or no memory.
    [[nodiscard]] bool start(Suite suite, const Sid& sid, Bytes ek_a, Bytes ek_b, Drbg& random, MutBytes hello);
    // Decrypts the Reply in place. False if it is not genuine, and then the real one may still follow.
    [[nodiscard]] bool finish(MutBytes reply, Bytes dk_a, TrafficKeys& keys) const;

private:
    Suite suite_;
    Transcript transcript_;
    Buffer dk_e_;
    Key x_a_;
};

// B decrypts the Hello in place and writes the Reply. Success does not prove who sent the Hello.
[[nodiscard]] bool respond(const Sid& sid, Bytes ek_a, Bytes ek_b, Bytes dk_b, MutBytes hello, Drbg& random,
                           MutBytes reply, TrafficKeys& keys);

}  // namespace nowseal
