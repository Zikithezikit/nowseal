#include "node.hpp"

#include <algorithm>
#include <utility>

#include "node_impl.hpp"

namespace nowseal {

bool NodeImpl::init(const Secrets& secrets, std::span<const PeerEntry> entries) {
    const Strength strength = config_.suite.identity;
    if (!kem::supported(strength) || !kem::supported(config_.suite.session)) return false;
    for (unsigned s = 0; s < 8; ++s) {
        if ((config_.accepted_sessions >> s & 1) && !kem::supported(static_cast<Strength>(s))) return false;
    }

    std::array<std::uint8_t, 48> entropy;
    host_.entropy(entropy);
    random_.instantiate(entropy, secrets.coin);
    wipe(entropy);
    random_.generate(cookie_key_);

    framed_ek_ = Buffer(kCookieSize + kem::ek_size(strength));
    dk_ = Buffer(kem::dk_size(strength));
    if (!framed_ek_ || !dk_) return false;
    if (!kem::keygen(strength, secrets.seed, framed_ek_.bytes().subspan(kCookieSize), dk_.bytes())) return false;
    identity_ = sha256({own_ek()});

    peers_.reset(new (std::nothrow) Peer[entries.size()]);
    if (!peers_) return false;
    for (const PeerEntry& entry : entries) {
        if (entry.hash == identity_) continue;
        Peer& p = peers_[count_++];
        p.mac = entry.mac;
        p.hash = entry.hash;
        p.ek = Buffer(kem::ek_size(strength));
        if (!p.ek) return false;
        p.inbox.emplace(timing_.reassembly);
        p.suite = config_.suite;
        p.reconnect_wait = timing_.reconnect_min;
    }
    return true;
}

void NodeImpl::receive(const Mac& from, Bytes message, std::uint64_t now) {
    Peer* p = find(from);
    if (p == nullptr) return host_.on_drop(from, Drop::unknown_sender);
    expire(*p, now);
    if (const auto record = parse_record(message)) {
        on_record(*p, *record, now);
    } else if (const auto piece = parse_piece(message)) {
        if (piece->type == Type::key_request) on_clear_request(*p, *piece, now);
        if (piece->type == Type::hello) on_clear_hello(*p, *piece, now);
        on_answer(*p, false, *piece, now);
    } else {
        drop(*p, Drop::malformed);
    }
}

std::uint64_t NodeImpl::poll(std::uint64_t now) {
    std::uint64_t next = kNever;
    for (Peer& p : peers()) next = std::min(next, poll_peer(p, now));
    return next;
}

Status NodeImpl::connect(const Mac& peer, std::uint64_t now) {
    Peer* p = find(peer);
    if (p == nullptr) return Status::unknown_peer;
    if (p->current || p->clear.attempt) return Status::ok;
    return start(*p, false, config_.suite, now);
}

Status NodeImpl::send(const Mac& peer, Bytes data, Mode mode, std::uint64_t now) {
    Peer* p = find(peer);
    if (p == nullptr) return Status::unknown_peer;
    const bool idle = !p->current && !p->clear.attempt && p->reconnect_at == kNever;

    if (mode == Mode::datagram) {
        if (data.size() > kMaxDatagram) return Status::too_long;
        if (Session* s = sending_session(*p)) {
            send_content(*p, *s, Kind::datagram, data);
            return Status::ok;
        }
        if (idle && start(*p, false, config_.suite, now) != Status::ok) return Status::no_memory;
        return Status::not_connected;
    }

    if (!p->sender) p->sender = make<Sender>(RetryPolicy{timing_.resend, timing_.resends});
    if (!p->sender) return Status::no_memory;
    const Status status = p->sender->send(data);
    if (status == Status::ok && idle && start(*p, false, config_.suite, now) != Status::ok) {
        schedule_reconnect(*p, now);
    }
    return status;
}

Status NodeImpl::swap(const Mac& peer, std::uint64_t now) {
    Peer* p = find(peer);
    if (p == nullptr) return Status::unknown_peer;
    if (!p->current) return Status::not_connected;
    if (p->draining || p->swap.attempt) return Status::busy;
    return start(*p, true, p->current->suite, now);
}

Status NodeImpl::close(const Mac& peer, std::uint64_t now, std::size_t& unconfirmed) {
    unconfirmed = 0;
    Peer* p = find(peer);
    if (p == nullptr) return Status::unknown_peer;
    if (Session* s = sending_session(*p)) send_content(*p, *s, Kind::close, {});
    p->clear = {};
    end_sessions(*p);
    if (p->sender) unconfirmed = p->sender->close();
    schedule_reconnect(*p, now);
    return Status::ok;
}

Peer* NodeImpl::find(const Mac& mac) {
    const auto found = std::ranges::find(peers(), mac, &Peer::mac);
    return found == peers().end() ? nullptr : &*found;
}

Session* NodeImpl::sending_session(Peer& p) {
    if (p.current) return p.current.get();
    return p.clear.attempt ? p.clear.attempt->session.get() : nullptr;
}

void NodeImpl::send_record(const Peer& p, Session& s, Kind kind, std::size_t content_size) {
    const std::span<std::uint8_t> out(out_);
    const auto header = out.first<kRecordHeaderSize>();
    const std::size_t size = 1 + content_size;
    write_record_header(s.sid, s.counter, header);
    out[kRecordHeaderSize] = static_cast<std::uint8_t>(kind);
    const MutBytes sealed = out.subspan(kRecordHeaderSize, size + kTagSize);
    seal(s.tx, s.counter++, header, sealed.first(size), sealed);
    host_.transmit(p.mac, out.first(kRecordHeaderSize + sealed.size()));
}

void NodeImpl::send_content(const Peer& p, Session& s, Kind kind, Bytes content) {
    std::ranges::copy(content, content_space().begin());
    send_record(p, s, kind, content.size());
}

void NodeImpl::send_reliable(Peer& p, Session& s, std::uint64_t now) {
    if (!p.sender) return;
    if (p.sender->needs_stream()) {
        Stream stream;
        random_.generate(stream);
        p.sender->start_stream(stream);
    }
    while (const auto content = p.sender->next(now, content_space())) send_record(p, s, content->kind, content->size);
}

void NodeImpl::schedule_reconnect(Peer& p, std::uint64_t now) {
    if (p.waiting()) {
        p.reconnect_at = now + p.reconnect_wait;
        p.reconnect_wait = std::min<std::uint64_t>(2 * p.reconnect_wait, timing_.reconnect_max);
    } else {
        p.reconnect_at = kNever;
        p.reconnect_wait = timing_.reconnect_min;
    }
}

void NodeImpl::fail_connect(Peer& p, std::uint64_t now) {
    p.clear.attempt.reset();
    if (p.sender) p.sender->session_ended();  // its Resume may have been the Proof
    schedule_reconnect(p, now);
    host_.on_event(p.mac, Event::connect_failed);
}

std::uint32_t NodeImpl::epoch(std::uint64_t now) const {
    return static_cast<std::uint32_t>((now - start_) / timing_.cookie_epoch);
}

void NodeImpl::on_record(Peer& p, const Record& record, std::uint64_t now) {
    Session* const sessions[] = {
        p.current.get(),
        p.draining.get(),
        p.clear.attempt ? p.clear.attempt->session.get() : nullptr,
        p.swap.attempt ? p.swap.attempt->session.get() : nullptr,
        p.clear.pending ? p.clear.pending->session.get() : nullptr,
        p.swap.pending ? p.swap.pending->session.get() : nullptr,
    };
    Buffer plain;
    Drop reason = Drop::unexpected;
    // More than one can match, because an outsider may choose the sid of a clear Hello.
    for (Session* s : sessions) {
        if (s == nullptr || s->sid != record.sid) continue;
        if (!s->window.fresh(record.counter)) {
            reason = Drop::repeated;
            continue;
        }
        if (!plain) plain = Buffer(record.sealed.size() - kTagSize);
        if (!plain) return drop(p, Drop::no_memory);
        if (!open(s->rx, record.counter, record.header, record.sealed, plain.bytes())) {
            reason = Drop::bad_tag;
            continue;
        }
        s->window.mark(record.counter);
        on_plaintext(p, *s, record.counter, plain.bytes(), now);
        return;
    }
    drop(p, reason);
}

void NodeImpl::on_plaintext(Peer& p, Session& s, std::uint64_t counter, Bytes plain, std::uint64_t now) {
    const auto kind = decode_kind(plain[0]);
    const Bytes content = plain.subspan(1);
    if (!kind) return drop(p, Drop::malformed);
    if (!content.empty() && (*kind == Kind::empty || *kind == Kind::ping || *kind == Kind::close)) {
        return drop(p, Drop::malformed);
    }
    p.last_heard = now;
    p.ping = {};
    if (*kind == Kind::close) {
        on_close(p, s, now);
        return;
    }

    const bool proof = owns(p.clear.pending, s) || owns(p.swap.pending, s);
    const bool in_current = &s != p.draining.get();
    const auto opened = open_if_new(p, s, now);
    const RecordPosition position{s.number, counter};
    const std::uint32_t current = p.current->number;
    const std::uint64_t sent = p.current->counter;
    if (opened) {
        host_.on_event(p.mac, *opened);
    } else if (in_current && p.swap.attempt && p.swap.attempt->probing) {
        fail_swap(p, now);  // the peer still uses the old session
    }
    if (!p.is_open(current)) return;

    switch (*kind) {
        case Kind::datagram:
            host_.on_message(p.mac, content);
            break;
        case Kind::reliable:
            on_reliable(p, content);
            break;
        case Kind::ack:
            if (p.sender) p.sender->on_ack(content, position);
            break;
        case Kind::resume:
            if (!p.receiver) p.receiver = make<Receiver>();
            if (p.receiver && p.receiver->on_resume(content, position)) send_ack(p);
            break;
        case Kind::swap:
            if (in_current) on_swap(p, content, counter, now);
            break;
        default:
            break;
    }

    if ((!proof && *kind != Kind::ping) || !p.is_open(current)) return;
    // Waiting data is as good an answer as an Empty record.
    if (p.current->counter == sent) send_reliable(p, *p.current, now);
    if (p.current->counter == sent) send_content(p, *p.current, Kind::empty, {});
}

void NodeImpl::on_reliable(Peer& p, Bytes content) {
    if (!p.receiver) return drop(p, Drop::early);
    const auto arrival = p.receiver->on_reliable(content);
    if (arrival == Receiver::Arrival::dropped) return drop(p, Drop::early);
    if (arrival == Receiver::Arrival::deliver) {
        host_.on_message(p.mac, content.subspan(4));
        while (const Buffer message = p.receiver->pop()) host_.on_message(p.mac, message.bytes());
    }
    if (p.current) send_ack(p);
}

std::optional<Event> NodeImpl::open_if_new(Peer& p, Session& s, std::uint64_t now) {
    if (owns(p.clear.pending, s)) {
        auto session = std::move(p.clear.pending->session);
        end_sessions(p);
        open_session(p, std::move(session), now);
        return Event::connected;
    }
    if (owns(p.clear.attempt, s)) {
        // Nothing else can be open, and the sender may already wait for the ACK of its Resume.
        open_session(p, std::move(p.clear.attempt->session), now);
        return Event::connected;
    }
    if (!owns(p.swap.pending, s) && !owns(p.swap.attempt, s)) return std::nullopt;

    auto session = std::move(owns(p.swap.pending, s) ? p.swap.pending->session : p.swap.attempt->session);
    p.current->inbox = Inbox(timing_.reassembly);
    p.draining = std::move(p.current);
    p.drained_at = now + timing_.overlap;
    p.swap = {};
    set_current(p, std::move(session), now);
    if (p.sender) p.sender->keys_swapped();
    return Event::keys_swapped;
}

void NodeImpl::open_session(Peer& p, std::unique_ptr<Session> session, std::uint64_t now) {
    p.clear = {};
    p.reconnect_at = kNever;
    p.reconnect_wait = timing_.reconnect_min;
    p.suite = session->suite;
    set_current(p, std::move(session), now);
}

void NodeImpl::set_current(Peer& p, std::unique_ptr<Session> session, std::uint64_t now) {
    session->number = ++p.sessions;
    p.next_swap = now + timing_.swap + (session->initiator ? 0 : timing_.swap_fallback);
    p.current = std::move(session);
}

void NodeImpl::end_sessions(Peer& p) {
    p.swap = {};
    p.draining.reset();
    p.current.reset();
    p.ping = {};
    if (p.sender) p.sender->session_ended();
    if (p.receiver) p.receiver->session_ended();
}

void NodeImpl::on_close(Peer& p, const Session& s, std::uint64_t now) {
    const bool known = p.current || p.clear.attempt;
    // A clear handshake that goes on beside an old session belongs to the time after the Close.
    if (owns(p.clear.pending, s) || owns(p.clear.attempt, s)) p.clear = {};
    end_sessions(p);
    schedule_reconnect(p, now);
    if (known) host_.on_event(p.mac, Event::closed);
}

void NodeImpl::lose(Peer& p, std::uint64_t now) {
    end_sessions(p);
    schedule_reconnect(p, now);
    host_.on_event(p.mac, Event::disconnected);
}

void NodeImpl::expire(Peer& p, std::uint64_t now) {
    for (Track* track : {&p.clear, &p.swap}) {
        if (track->pending && now >= track->pending->opened + timing_.pending) track->pending.reset();
    }
    if (p.draining && now >= p.drained_at) p.draining.reset();
}

std::uint64_t NodeImpl::poll_peer(Peer& p, std::uint64_t now) {
    expire(p, now);
    std::uint64_t next = p.inbox->poll(now);
    for (const bool swapping : {false, true}) {
        const Track& track = p.track(swapping);
        if (track.attempt) next = std::min(next, poll_attempt(p, swapping, now));
        if (track.pending) next = std::min(next, track.pending->opened + timing_.pending);
    }
    if (p.draining) next = std::min(next, p.drained_at);
    if (p.current) return std::min(next, poll_session(p, now));
    if (p.clear.attempt || now < p.reconnect_at) return std::min(next, p.reconnect_at);

    if (start(p, false, p.suite, now) != Status::ok) fail_connect(p, now);
    return now;
}

std::uint64_t NodeImpl::poll_attempt(Peer& p, bool swapping, std::uint64_t now) {
    Attempt& a = *p.track(swapping).attempt;
    a.key_reply.poll(now);
    a.reply.poll(now);
    const bool given_up = a.timer.given_up(now, 0, retry_);
    const bool due = now >= a.timer.due() && !given_up;

    if (a.session) {
        if (now >= a.deadline) {
            if (!swapping) {
                fail_connect(p, now);
                return now;
            }
            if (!a.probing) {
                a.probing = true;
                p.ping = {};
                send_ping(p, now);
            }
            return kNever;  // the Ping gets an answer or ends the session
        }
        if (due) {
            send_content(p, *a.session, Kind::ping, {});
            a.timer.sent(now, retry_);
        }
        return given_up ? a.deadline : std::min(a.deadline, a.timer.due());
    }

    if (given_up) {
        swapping ? fail_swap(p, now) : fail_connect(p, now);
        return now;
    }
    if (due) {
        // Outsiders can forge a clear Key reply, so A keeps asking for the real one. In a swap they cannot.
        if (!a.hello || !swapping) send_key_request(p, swapping);
        if (a.hello) send_hello(p, swapping);
        a.timer.sent(now, retry_);
    }
    return std::min({a.timer.due(), a.key_reply.poll(now), a.reply.poll(now)});
}

void NodeImpl::send_ping(Peer& p, std::uint64_t now) {
    send_content(p, *p.current, Kind::ping, {});
    p.ping.sent(now, retry_);
}

std::uint64_t NodeImpl::ping_due(const Peer& p) const {
    return p.ping.was_sent() ? p.ping.due() : p.last_heard + timing_.ping;
}

std::uint64_t NodeImpl::poll_session(Peer& p, std::uint64_t now) {
    if (p.ping.given_up(now, p.last_heard, retry_) || (p.sender && p.sender->peer_lost(now, p.last_heard))) {
        lose(p, now);
        return now;
    }
    if (now >= ping_due(p)) send_ping(p, now);
    send_reliable(p, *p.current, now);

    std::uint64_t next = std::min(ping_due(p), p.current->inbox.poll(now));
    if (p.sender) next = std::min(next, p.sender->due());
    if (p.draining || p.swap.attempt || p.swap.pending) return next;
    if (now < p.next_swap) return std::min(next, p.next_swap);
    if (start(p, true, p.current->suite, now) != Status::ok) fail_swap(p, now);
    return now;
}

Secrets make_secrets(std::span<const std::uint8_t, 48> entropy) {
    Drbg random;
    random.instantiate(entropy, {});
    Secrets secrets;
    random.generate(secrets.coin);
    random.generate(secrets.seed);
    return secrets;
}

std::unique_ptr<Node> Node::create(const Config& config, const Secrets& secrets, std::span<const PeerEntry> peers,
                                   Host& host, std::uint64_t now) {
    auto node = make<NodeImpl>(config, host, now);
    if (!node || !node->init(secrets, peers)) return nullptr;
    return node;
}

}  // namespace nowseal
