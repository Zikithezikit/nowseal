// The implementation of Node. Handshakes are in node_handshake.cpp, everything else is in node.cpp.
#pragma once

#include "node.hpp"
#include "peer.hpp"

namespace nowseal {

class NodeImpl final : public Node {
public:
    NodeImpl(const Config& config, Host& host, std::uint64_t now)
        : config_(config),
          timing_(config_.timing),
          retry_{config.timing.retry, config.timing.retries},
          host_(host),
          start_(now) {}

    bool init(const Secrets& secrets, std::span<const PeerEntry> entries);
    const Hash& identity() const override { return identity_; }
    std::size_t peer_count() const override { return count_; }
    Mac peer(std::size_t index) const override { return peers_[index].mac; }

    void receive(const Mac& from, Bytes message, std::uint64_t now) override;
    std::uint64_t poll(std::uint64_t now) override;
    Status connect(const Mac& peer, std::uint64_t now) override;
    Status send(const Mac& peer, Bytes data, Mode mode, std::uint64_t now) override;
    Status swap(const Mac& peer, std::uint64_t now) override;
    Status close(const Mac& peer, std::uint64_t now, std::size_t& unconfirmed) override;

private:
    std::span<Peer> peers() { return {peers_.get(), count_}; }
    MutBytes own_ek() { return framed_ek_.bytes().subspan(kCookieSize); }
    MutBytes content_space() { return std::span(out_).subspan(kRecordHeaderSize + 1); }

    Peer* find(const Mac& mac);
    void drop(const Peer& p, Drop reason) { host_.on_drop(p.mac, reason); }

    // Until the first session has its Answer, records already go out under its keys.
    static Session* sending_session(Peer& p);

    // Seals the content that is already in content_space().
    void send_record(const Peer& p, Session& s, Kind kind, std::size_t content_size);
    void send_content(const Peer& p, Session& s, Kind kind, Bytes content);

    // The messages of a swap travel inside records of the open session.
    void send_message(Peer& p, bool swapping, Type type, const Sid& sid, Bytes message);
    void send_key_reply(Peer& p, bool swapping, Suite suite, const Sid& sid, std::uint64_t now);
    void send_stored_reply(Peer& p, bool swapping, std::uint64_t now);
    void send_key_request(Peer& p, bool swapping);
    void send_hello(Peer& p, bool swapping);
    void send_reliable(Peer& p, Session& s, std::uint64_t now);

    void reseed();

    // Clear pending handshakes are left out, because they must not block a sid.
    static bool sid_in_use(const Peer& p, const Sid& sid);
    bool lower_than(const Peer& p) const { return identity_ < p.hash; }

    // Both sides connect at once: the lower H(ek) goes on with its own attempt.
    bool ignores_attempts(Peer& p, bool swapping) const { return p.track(swapping).attempt && lower_than(p); }

    Status start(Peer& p, bool swapping, Suite suite, std::uint64_t now);
    void schedule_reconnect(Peer& p, std::uint64_t now);
    void fail_connect(Peer& p, std::uint64_t now);
    void fail_swap(Peer& p, std::uint64_t now);

    // Key replies and Replies.
    void on_answer(Peer& p, bool swapping, const Piece& piece, std::uint64_t now);
    void on_key_reply(Peer& p, bool swapping, Attempt& a, Bytes message, std::uint64_t now);
    void on_reply(Peer& p, bool swapping, Attempt& a, Buffer& message, std::uint64_t now);

    std::uint32_t epoch(std::uint64_t now) const;
    Cookie make_cookie(const Peer& p, Suite suite, const Sid& sid, std::uint32_t epoch) const;
    bool valid_cookie(const Peer& p, Suite suite, const Sid& sid, Bytes cookie, std::uint64_t now) const;
    bool store_key(Peer& p, Bytes ek);
    bool accepts(const std::optional<Suite>& suite) const;
    void on_clear_request(Peer& p, const Piece& piece, std::uint64_t now);
    void on_clear_hello(Peer& p, const Piece& piece, std::uint64_t now);

    // The checks of a clear Hello that cost little: is it new, is there a slot, and may it cause public-key work?
    bool welcome(Peer& p, const Sid& sid, std::uint64_t digest, std::uint64_t now);

    // The peer whose pending handshake has to go before p can have a new one, or nullptr if a slot is free.
    Peer* full_slot(Peer& p);
    std::unique_ptr<Pending> answer_hello(Peer& p, const Sid& sid, Buffer& message, std::uint64_t now);
    void on_swap(Peer& p, Bytes content, std::uint64_t counter, std::uint64_t now);
    void on_swap_request(Peer& p, const Piece& piece, std::uint64_t counter, std::uint64_t now);
    void on_swap_hello(Peer& p, const Piece& piece, std::uint64_t counter, std::uint64_t now);

    void on_record(Peer& p, const Record& record, std::uint64_t now);

    // s may be gone after any call to the host.
    void on_plaintext(Peer& p, Session& s, std::uint64_t counter, Bytes plain, std::uint64_t now);
    void on_reliable(Peer& p, Bytes content);
    void send_ack(Peer& p) { send_content(p, *p.current, Kind::ack, p.receiver->ack()); }

    // The Proof or the Answer has arrived in s. Returns nothing if s was open before.
    std::optional<Event> open_if_new(Peer& p, Session& s, std::uint64_t now);
    void open_session(Peer& p, std::unique_ptr<Session> session, std::uint64_t now);
    void set_current(Peer& p, std::unique_ptr<Session> session, std::uint64_t now);
    void end_sessions(Peer& p);
    void on_close(Peer& p, const Session& s, std::uint64_t now);
    void lose(Peer& p, std::uint64_t now);

    // Each timer function returns the time of its next work, which is now if the host was called.
    void expire(Peer& p, std::uint64_t now);
    std::uint64_t poll_peer(Peer& p, std::uint64_t now);
    std::uint64_t poll_attempt(Peer& p, bool swapping, std::uint64_t now);
    void send_ping(Peer& p, std::uint64_t now);
    std::uint64_t ping_due(const Peer& p) const;
    std::uint64_t poll_session(Peer& p, std::uint64_t now);

    struct RecentHello {
        std::uint64_t digest = 0;
        std::uint64_t expires = 0;
    };

    const Config config_;
    const Timing& timing_;
    const RetryPolicy retry_;
    Host& host_;
    const std::uint64_t start_;
    Drbg random_;
    Key cookie_key_;
    Hash identity_{};
    Buffer framed_ek_;  // room for a cookie, then our public key, so that a Key reply needs no copy
    Buffer dk_;
    std::unique_ptr<Peer[]> peers_;
    std::size_t count_ = 0;
    RateLimit<5> work_;                      // clear Hellos that reach decapsulation
    std::array<RecentHello, 150> recent_{};  // all that this rate allows in 29.6 seconds
    std::size_t next_recent_ = 0;
    std::array<std::uint8_t, kMaxFrame> out_{};
};

}  // namespace nowseal
