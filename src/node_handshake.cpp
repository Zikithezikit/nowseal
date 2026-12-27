#include <algorithm>
#include <string_view>
#include <utility>

#include "bytes.hpp"
#include "node_impl.hpp"

namespace nowseal {
namespace {

constexpr std::size_t kPendingSlots = 4;
constexpr std::uint32_t kReplyInterval = 200;
constexpr std::size_t kExtraHellos = 4;  // for each attempt, sent at once because of a new cookie

// Recognises a copy of a clear Hello by its first part, but not by the sid or the cookie, which cost nothing to change.
std::uint64_t hello_digest(Bytes message) {
    const Bytes part = message.first(kPieceSize);
    const Hash hash = sha256({part.first(1), part.subspan(1 + kCookieSize)});
    return load_le64(std::span(hash).first<8>());
}

}  // namespace

void NodeImpl::send_message(Peer& p, bool swapping, Type type, const Sid& sid, Bytes message) {
    for (std::size_t part = 0; part < part_count(message.size()); ++part) {
        if (swapping) {
            send_record(p, *p.current, Kind::swap, write_piece(type, sid, message, part, content_space()));
        } else {
            host_.transmit(p.mac, Bytes(out_).first(write_piece(type, sid, message, part, out_)));
        }
    }
}

void NodeImpl::send_key_reply(Peer& p, bool swapping, Suite suite, const Sid& sid, std::uint64_t now) {
    std::ranges::copy(make_cookie(p, suite, sid, epoch(now)), framed_ek_.bytes().begin());
    send_message(p, swapping, Type::key_reply, sid, framed_ek_.bytes());
}

void NodeImpl::send_stored_reply(Peer& p, bool swapping, std::uint64_t now) {
    Pending& pending = *p.track(swapping).pending;
    if (pending.replied && now < *pending.replied + kReplyInterval) return;
    pending.replied = now;
    send_message(p, swapping, Type::reply, pending.sid, pending.reply.bytes());
}

void NodeImpl::send_key_request(Peer& p, bool swapping) {
    const Attempt& a = *p.track(swapping).attempt;
    // The place of the cookie in a Key reply has room for the suite byte in front of the key.
    const MutBytes message = framed_ek_.bytes().subspan(kCookieSize - 1);
    message[0] = encode_suite(a.suite);
    send_message(p, swapping, Type::key_request, a.sid, message);
}

void NodeImpl::send_hello(Peer& p, bool swapping) {
    Attempt& a = *p.track(swapping).attempt;
    std::ranges::copy(a.cookies[a.cookie_turn], a.hello.bytes().subspan(1).begin());
    a.cookie_turn = (a.cookie_turn + 1) % std::min(a.cookie_count, a.cookies.size());
    send_message(p, swapping, Type::hello, a.sid, a.hello.bytes());
}

void NodeImpl::reseed() {
    Key entropy;
    host_.entropy(entropy);
    random_.reseed(entropy);
}

bool NodeImpl::sid_in_use(const Peer& p, const Sid& sid) {
    return has_sid(p.current, sid) || has_sid(p.draining, sid) || has_sid(p.swap.pending, sid) ||
           has_sid(p.swap.attempt, sid);
}

Status NodeImpl::start(Peer& p, bool swapping, Suite suite, std::uint64_t now) {
    auto attempt = make<Attempt>(suite, timing_.reassembly);
    if (!attempt) return Status::no_memory;
    reseed();
    do {
        random_.generate(attempt->sid);
    } while (sid_in_use(p, attempt->sid) || has_sid(p.clear.pending, attempt->sid));

    Track& track = p.track(swapping);
    if (lower_than(p)) track.pending.reset();
    track.attempt = std::move(attempt);
    if (!swapping) p.reconnect_at = kNever;
    send_key_request(p, swapping);
    track.attempt->timer.sent(now, retry_);
    return Status::ok;
}

void NodeImpl::fail_swap(Peer& p, std::uint64_t now) {
    p.swap.attempt.reset();
    p.next_swap = now + timing_.swap_fallback;
    host_.on_event(p.mac, Event::swap_failed);
}

void NodeImpl::on_answer(Peer& p, bool swapping, const Piece& piece, std::uint64_t now) {
    if (piece.type != Type::key_reply && piece.type != Type::reply) return;
    Attempt* a = p.track(swapping).attempt.get();
    if (a == nullptr || a->session || a->sid != piece.sid || (piece.type == Type::reply && !a->hello)) {
        return drop(p, Drop::unexpected);
    }
    const std::size_t size = message_size(piece.type, a->suite);
    if (piece.type == Type::key_reply) {
        if (Buffer message = a->key_reply.add(piece, size, now)) on_key_reply(p, swapping, *a, message.bytes(), now);
    } else if (Buffer message = a->reply.add(piece, size, now)) {
        on_reply(p, swapping, *a, message, now);
    }
}

void NodeImpl::on_key_reply(Peer& p, bool swapping, Attempt& a, Bytes message, std::uint64_t now) {
    // In a swap only the peer can answer, so its first cookie is good.
    if (swapping && a.hello) return;
    if (!store_key(p, message.subspan(kCookieSize))) return;

    Cookie cookie;
    std::ranges::copy(message.first(kCookieSize), cookie.begin());
    const auto known = std::span(a.cookies).first(std::min(a.cookie_count, a.cookies.size()));
    if (std::ranges::find(known, cookie) != known.end()) return;

    if (!a.hello) {
        Buffer hello(message_size(Type::hello, a.suite));
        if (!hello) return drop(p, Drop::no_memory);
        a.secrets.emplace();
        if (!a.secrets->start(a.suite, a.sid, own_ek(), p.ek.bytes(), random_, hello.bytes())) {
            a.secrets.reset();
            return;
        }
        a.hello = std::move(hello);
        a.timer = {};
        a.timer.sent(now, retry_);
    }
    a.cookie_turn = a.cookie_count++ % a.cookies.size();
    a.cookies[a.cookie_turn] = cookie;
    // Later cookies wait for the next repeat, so that forged Key replies cannot make this device fill the channel.
    if (a.cookie_count <= 1 + kExtraHellos) send_hello(p, swapping);
}

void NodeImpl::on_reply(Peer& p, bool swapping, Attempt& a, Buffer& message, std::uint64_t now) {
    TrafficKeys keys;
    if (!a.secrets->finish(message.bytes(), dk_.bytes(), keys)) return drop(p, Drop::bad_tag);
    a.session = make<Session>(a.sid, a.suite, true, keys, timing_.reassembly);
    if (!a.session) return drop(p, Drop::no_memory);
    a.secrets.reset();
    a.hello = {};
    a.deadline = now + timing_.pending;

    // The Proof is the first record. Waiting messages start with a Resume, which serves as well as a Ping.
    if (!swapping) send_reliable(p, *a.session, now);
    if (a.session->counter == 0) send_content(p, *a.session, Kind::ping, {});
    a.timer = {};
    a.timer.sent(now, retry_);
}

Cookie NodeImpl::make_cookie(const Peer& p, Suite suite, const Sid& sid, std::uint32_t epoch) const {
    static constexpr std::string_view kLabel = "nowseal/v1/cookie";
    const std::uint8_t suite_byte = encode_suite(suite);
    std::array<std::uint8_t, 4> epoch_bytes;
    store_le32(epoch_bytes, epoch);
    const Hash mac = hmac_sha256(cookie_key_, {{reinterpret_cast<const std::uint8_t*>(kLabel.data()), kLabel.size()},
                                               {&suite_byte, 1},
                                               sid,
                                               p.hash,
                                               epoch_bytes});
    Cookie cookie;
    std::copy_n(mac.begin(), cookie.size(), cookie.begin());
    return cookie;
}

bool NodeImpl::valid_cookie(const Peer& p, Suite suite, const Sid& sid, Bytes cookie, std::uint64_t now) const {
    const std::uint32_t current = epoch(now);
    return equal_ct(cookie, make_cookie(p, suite, sid, current)) ||
           (current > 0 && equal_ct(cookie, make_cookie(p, suite, sid, current - 1)));
}

bool NodeImpl::store_key(Peer& p, Bytes ek) {
    if (!equal_ct(sha256({ek}), p.hash) || !kem::check_ek(config_.suite.identity, ek)) {
        drop(p, Drop::wrong_key);
        return false;
    }
    std::ranges::copy(ek, p.ek.bytes().begin());
    p.has_ek = true;
    return true;
}

bool NodeImpl::accepts(const std::optional<Suite>& suite) const {
    return suite && suite->identity == config_.suite.identity &&
           (config_.accepted_sessions >> static_cast<int>(suite->session) & 1);
}

void NodeImpl::on_clear_request(Peer& p, const Piece& piece, std::uint64_t now) {
    if (ignores_attempts(p, false)) return drop(p, Drop::busy);
    if (sid_in_use(p, piece.sid)) return drop(p, Drop::repeated);
    std::size_t size = 0;
    if (piece.part == 0) {
        const auto suite = decode_suite(piece.data[0]);
        if (!accepts(suite)) return drop(p, Drop::wrong_suite);
        size = message_size(Type::key_request, *suite);
    }
    const Buffer message = p.inbox->request.add(piece, size, now);
    if (!message || !store_key(p, message.bytes().subspan(1))) return;
    send_key_reply(p, false, *decode_suite(message.bytes()[0]), piece.sid, now);
}

void NodeImpl::on_clear_hello(Peer& p, const Piece& piece, std::uint64_t now) {
    if (ignores_attempts(p, false)) return drop(p, Drop::busy);
    if (sid_in_use(p, piece.sid)) return drop(p, Drop::repeated);
    if (!p.has_ek) return drop(p, Drop::bad_cookie);
    std::size_t size = 0;
    if (piece.part == 0) {
        const auto suite = decode_suite(piece.data[0]);
        if (!accepts(suite)) return drop(p, Drop::wrong_suite);
        if (piece.data.size() != kPieceSize) return drop(p, Drop::malformed);
        if (!valid_cookie(p, *suite, piece.sid, piece.data.subspan(1, kCookieSize), now)) {
            return drop(p, Drop::bad_cookie);
        }
        if (!welcome(p, piece.sid, hello_digest(piece.data), now)) return;
        size = message_size(Type::hello, *suite);
    }
    Buffer message = p.inbox->hello.add(piece, size, now);
    if (!message) return;

    // Another Hello may have taken the slot since part 0.
    const std::uint64_t digest = hello_digest(message.bytes());
    if (!welcome(p, piece.sid, digest, now)) return;
    p.work.count(now);
    work_.count(now);
    auto pending = answer_hello(p, piece.sid, message, now);
    if (!pending) return;

    pending->digest = digest;
    if (Peer* replaced = full_slot(p)) replaced->clear.pending.reset();
    p.clear.pending = std::move(pending);
    // A sends this Hello again until its last retry, perhaps with a new cookie, which then lives for two epochs.
    const std::uint64_t repeats = std::uint64_t{timing_.retry} << (timing_.retries + 1);
    recent_[next_recent_] = {digest, now + repeats + 2 * std::uint64_t{timing_.cookie_epoch}};
    next_recent_ = (next_recent_ + 1) % recent_.size();
    send_stored_reply(p, false, now);
}

bool NodeImpl::welcome(Peer& p, const Sid& sid, std::uint64_t digest, std::uint64_t now) {
    for (const RecentHello& hello : recent_) {
        if (hello.digest != digest || now >= hello.expires) continue;
        if (has_sid(p.clear.pending, sid) && p.clear.pending->digest == digest) {
            send_stored_reply(p, false, now);
        } else {
            drop(p, Drop::repeated);
        }
        return false;
    }
    const Peer* replaced = full_slot(p);
    const bool held = replaced != nullptr && now < replaced->clear.pending->opened + timing_.hold;
    if (!held && p.work.ready(now) && work_.ready(now)) return true;
    drop(p, Drop::busy);
    return false;
}

Peer* NodeImpl::full_slot(Peer& p) {
    if (p.clear.pending) return &p;
    std::size_t used = 0;
    Peer* oldest = nullptr;
    for (Peer& other : peers()) {
        if (!other.clear.pending) continue;
        ++used;
        if (oldest == nullptr || other.clear.pending->opened < oldest->clear.pending->opened) oldest = &other;
    }
    return used < kPendingSlots ? nullptr : oldest;
}

std::unique_ptr<Pending> NodeImpl::answer_hello(Peer& p, const Sid& sid, Buffer& message, std::uint64_t now) {
    const Suite suite = *decode_suite(message.bytes()[0]);
    auto pending = make<Pending>(Pending{sid, 0, now, {}, Buffer(message_size(Type::reply, suite)), nullptr});
    if (!pending || !pending->reply) {
        drop(p, Drop::no_memory);
        return nullptr;
    }
    reseed();
    TrafficKeys keys;
    if (!respond(sid, p.ek.bytes(), own_ek(), dk_.bytes(), message.bytes(), random_, pending->reply.bytes(), keys)) {
        drop(p, Drop::bad_tag);
        return nullptr;
    }
    pending->session = make<Session>(sid, suite, false, keys, timing_.reassembly);
    if (!pending->session) {
        drop(p, Drop::no_memory);
        return nullptr;
    }
    return pending;
}

void NodeImpl::on_swap(Peer& p, Bytes content, std::uint64_t counter, std::uint64_t now) {
    const auto piece = parse_piece(content);
    if (!piece) return drop(p, Drop::malformed);
    if (piece->type == Type::key_request) on_swap_request(p, *piece, counter, now);
    if (piece->type == Type::hello) on_swap_hello(p, *piece, counter, now);
    on_answer(p, true, *piece, now);
}

void NodeImpl::on_swap_request(Peer& p, const Piece& piece, std::uint64_t counter, std::uint64_t now) {
    Session& s = *p.current;
    if (ignores_attempts(p, true)) return drop(p, Drop::busy);
    const bool known = s.swap_sid == piece.sid;
    if (!known && ((s.swap_sid && counter < s.swap_floor) || sid_in_use(p, piece.sid))) {
        return drop(p, Drop::repeated);
    }
    if (known) s.swap_floor = std::min(s.swap_floor, counter);

    const std::size_t size = message_size(Type::key_request, s.suite);
    const Buffer message = s.inbox.request.add(piece, size, now);
    if (!message) return;
    if (message.bytes()[0] != encode_suite(s.suite)) return drop(p, Drop::wrong_suite);
    if (!store_key(p, message.bytes().subspan(1))) return;
    if (!known) {
        s.swap_sid = piece.sid;
        s.swap_floor = counter;
        s.swap_answered = false;
        s.inbox.hello.clear();
        p.swap.pending.reset();
    }
    send_key_reply(p, true, s.suite, piece.sid, now);
}

void NodeImpl::on_swap_hello(Peer& p, const Piece& piece, std::uint64_t counter, std::uint64_t now) {
    Session& s = *p.current;
    if (ignores_attempts(p, true)) return drop(p, Drop::busy);
    if (s.swap_sid != piece.sid) return drop(p, Drop::unexpected);
    s.swap_floor = std::min(s.swap_floor, counter);
    if (s.swap_answered) {
        if (piece.part == 0 && p.swap.pending) send_stored_reply(p, true, now);
        return;
    }
    Buffer message = s.inbox.hello.add(piece, message_size(Type::hello, s.suite), now);
    if (!message) return;
    if (message.bytes()[0] != encode_suite(s.suite)) return drop(p, Drop::wrong_suite);
    p.swap.pending = answer_hello(p, piece.sid, message, now);
    if (!p.swap.pending) return;
    s.swap_answered = true;
    send_stored_reply(p, true, now);
}

}  // namespace nowseal
