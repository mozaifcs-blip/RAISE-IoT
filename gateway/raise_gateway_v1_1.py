"""
raise_gateway_v1_1.py -- RAISE admission gateway (artifact v1.1), plus the baseline defenses.

All modes sit in front of the same MQTT broker. They differ only in the
accounting rule applied to failed admissions.

  none        no defense: every attempt is forwarded to the broker.
  naive       lock out the CLAIMED NAME after L failures (BAN_SECONDS).
  reputation  per-name trust score, -0.25 per failure, deny below 0.25.
  ipban       ban the SOURCE address after L failures (BAN_SECONDS).
  raise       RAISE as specified in the paper:
                * the device presents (id, n, tau), tau = HMAC-SHA256(k_id, id|n),
                  carried in the MQTT password field as "<ts>.<nonce>:<tag>";
                * the gateway verifies tau with k_id, rejects stale or replayed n;
                * failures are charged to the raw source only; after L failures
                  the source is throttled for THROTTLE_SECONDS (invalid attempts
                  from it are then dropped silently, without any reply);
                * a valid tau is admitted even from a throttled source;
                * an identity's standing is never changed by a failure.
                Unauthenticated attempts never reach the broker.

Counters are written every 0.5 s to data/gw_<LABEL>.json.
"""
import socket, threading, time, os, json, hmac, hashlib, sys

MODE        = os.environ.get("MODE", "naive").lower()
LABEL       = os.environ.get("LABEL", MODE)
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "1883"))
BROKER_HOST = os.environ.get("BROKER_HOST", "broker")
BROKER_PORT = int(os.environ.get("BROKER_PORT", "1883"))
L           = int(os.environ.get("L", "5"))
BAN         = float(os.environ.get("BAN_SECONDS", "300"))
THROTTLE    = float(os.environ.get("THROTTLE_SECONDS", os.environ.get("BAN_SECONDS", "300")))
FRESH       = float(os.environ.get("FRESH_SECONDS", "30"))
QUIET       = os.environ.get("QUIET", "0") == "1"
KEYS        = {os.environ.get("VICTIM_ID", "sensor-01"): bytes.fromhex(os.environ["DEVICE_KEY"])}
BROKER_PW   = {os.environ.get("VICTIM_ID", "sensor-01"): os.environ.get("BROKER_PW", "S3nsor_pw_01")}
REP_START, REP_PENALTY, REP_THRESH = 1.0, 0.25, 0.25
WINDOW      = float(os.environ.get("WINDOW", "0"))        # naive/ipban: failures expire after WINDOW s (0 = never)
REP_RECOVERY = float(os.environ.get("REP_RECOVERY", "0")) # reputation: trust regained per second
DENY = b"\x20\x02\x00\x05"

lock = threading.Lock()
fail_name, ban_name = {}, {}
fail_src, ban_src = {}, {}
ipfail = {}
rep = {}
rep_t = {}
seen_nonce = {}


def count_fail(table, key, now):
    """Record one failure for key; return how many are inside the window."""
    ts = table.setdefault(key, [])
    ts.append(now)
    if WINDOW > 0:
        table[key] = ts = [t for t in ts if now - t <= WINDOW]
    return len(ts)


def trust(cid, now):
    v = rep.get(cid, REP_START)
    if REP_RECOVERY > 0 and cid in rep_t:
        v = min(REP_START, v + REP_RECOVERY * (now - rep_t[cid]))
    return v
S = dict(attempts=0, admitted=0, denied_at_gateway=0, silent_drops=0,
         forwarded=0, broker_rejected=0, identity_penalties=0,
         replays_rejected=0, stale_rejected=0, bad_tag=0, throttle_events=0)


def log(msg, force=False):
    if force or not QUIET:
        print(msg, flush=True)


def bump(k, n=1):
    with lock:
        S[k] += n


def writer():
    os.makedirs("data", exist_ok=True)
    while True:
        with lock:
            snap = dict(S, mode=MODE, label=LABEL, L=L, ban_s=BAN, throttle_s=THROTTLE,
                        window_s=WINDOW, rep_recovery=REP_RECOVERY)
        tmp = f"data/gw_{LABEL}.json.tmp"
        with open(tmp, "w") as f:
            json.dump(snap, f)
        os.replace(tmp, f"data/gw_{LABEL}.json")
        time.sleep(0.5)


# ---------------- MQTT helpers ----------------
def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        c = sock.recv(n - len(data))
        if not c:
            return None
        data += c
    return data


def read_packet(sock):
    hdr = recv_exact(sock, 1)
    if not hdr:
        return None, None, None
    rlb, mult, rl = b"", 1, 0
    while True:
        eb = recv_exact(sock, 1)
        if not eb:
            return None, None, None
        rlb += eb
        rl += (eb[0] & 0x7F) * mult
        if not eb[0] & 0x80:
            break
        mult *= 128
        if mult > 128 ** 3:
            return None, None, None
    body = b"" if rl == 0 else recv_exact(sock, rl)
    if rl and body is None:
        return None, None, None
    return hdr[0], body, hdr + rlb + body


def _s(x):
    b = x.encode() if isinstance(x, str) else x
    return len(b).to_bytes(2, "big") + b


def _varint(n):
    out = b""
    while True:
        d = n % 128; n //= 128
        if n:
            d |= 0x80
        out += bytes([d])
        if not n:
            return out


def build_connect(cid, user, pw):
    rem = b"\x00\x04MQTT\x04\xC2\x00\x3c" + _s(cid) + _s(user) + _s(pw)
    return b"\x10" + _varint(len(rem)) + rem


def parse_connect(body):
    """Return (client_id, username, password) for MQTT 3.1.1 CONNECT (no will)."""
    i = 2 + int.from_bytes(body[0:2], "big")
    i += 1                      # protocol level
    flags = body[i]; i += 1
    i += 2                      # keepalive
    def field(j):
        n = int.from_bytes(body[j:j + 2], "big")
        return body[j + 2:j + 2 + n], j + 2 + n
    cid, i = field(i)
    if flags & 0x04:            # will flag: skip topic + message
        _, i = field(i); _, i = field(i)
    user = pw = b""
    if flags & 0x80:
        user, i = field(i)
    if flags & 0x40:
        pw, i = field(i)
    return cid.decode("utf-8", "replace"), user.decode("utf-8", "replace"), pw.decode("utf-8", "replace")


# ---------------- RAISE proof check ----------------
def verify_pop(cid, cred, now):
    """Return 'ok', 'unknown', 'malformed', 'stale', 'replay' or 'bad_tag'."""
    key = KEYS.get(cid)
    if key is None:
        return "unknown"
    try:
        n, tag = cred.split(":", 1)
        ts = int(n.split(".", 1)[0])
    except Exception:
        return "malformed"
    if abs(now - ts) > FRESH:
        return "stale"
    want = hmac.new(key, f"{cid}|{n}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, tag):
        return "bad_tag"
    with lock:
        for k in [k for k, exp in seen_nonce.items() if exp < now]:
            del seen_nonce[k]
        if (cid, n) in seen_nonce:
            return "replay"
        seen_nonce[(cid, n)] = now + 2 * FRESH
    return "ok"


# ---------------- forwarding ----------------
def pump(a, b):
    try:
        while True:
            d = a.recv(4096)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass


def forward(client, raw):
    """Send CONNECT to the broker. Return (accepted, broker_sock, connack_raw)."""
    bump("forwarded")
    b = socket.create_connection((BROKER_HOST, BROKER_PORT), timeout=10)
    b.settimeout(None)
    b.sendall(raw)
    bt, bb, braw = read_packet(b)
    ok = bt is not None and (bt >> 4) == 2 and len(bb) >= 2 and bb[1] == 0
    if not ok:
        bump("broker_rejected")
    return ok, b, braw


def splice(client, broker, braw):
    client.sendall(braw)
    threading.Thread(target=pump, args=(client, broker), daemon=True).start()
    pump(broker, client)


def handle(client, addr):
    src = addr[0]
    try:
        client.settimeout(5)
        pt, body, raw = read_packet(client)
        if pt is None or (pt >> 4) != 1:
            client.close(); return
        client.settimeout(None)
        cid, user, pw = parse_connect(body)
        now = time.time()
        bump("attempts")

        # ---------- RAISE ----------
        if MODE == "raise":
            verdict = verify_pop(cid, pw, now)
            if verdict == "ok":
                with lock:
                    fail_src[src] = 0
                ok, b, braw = forward(client, build_connect(cid, user, BROKER_PW[cid]))
                if ok:
                    bump("admitted")
                    log(f"[gateway/raise] ADMIT '{cid}' from {src} (valid proof)")
                    splice(client, b, braw)
                else:
                    b.close(); client.sendall(braw or DENY); client.close()
                return
            key = {"replay": "replays_rejected", "stale": "stale_rejected"}.get(verdict, "bad_tag")
            bump(key)
            with lock:
                fail_src[src] = fail_src.get(src, 0) + 1
                throttled = now < ban_src.get(src, 0)
                if not throttled and fail_src[src] >= L:
                    ban_src[src] = now + THROTTLE; fail_src[src] = 0
                    S["throttle_events"] += 1
                    log(f"   >> raise THROTTLES source {src} for {THROTTLE:.0f}s "
                        f"(identity '{cid}' standing UNCHANGED)", force=True)
            if throttled:
                bump("silent_drops"); client.close(); return
            bump("denied_at_gateway")
            log(f"[gateway/raise] DENY '{cid}' from {src} ({verdict}); identity standing UNCHANGED")
            client.sendall(DENY); client.close(); return

        # ---------- baselines: pre-checks ----------
        with lock:
            if MODE == "naive" and now < ban_name.get(cid, 0):
                blocked = f"name '{cid}' BANNED"
            elif MODE == "ipban" and now < ban_src.get(src, 0):
                blocked = f"source {src} BANNED"
            elif MODE == "reputation" and trust(cid, now) < REP_THRESH:
                blocked = f"name '{cid}' DISTRUSTED (trust {trust(cid, now):.2f})"
            else:
                blocked = None
        if blocked:
            bump("denied_at_gateway")
            log(f"[gateway/{MODE}] DENY '{cid}' from {src} ({blocked})")
            client.sendall(DENY); client.close(); return

        ok, b, braw = forward(client, raw)
        if ok:
            bump("admitted")
            log(f"[gateway/{MODE}] ADMIT '{cid}' from {src}")
            splice(client, b, braw); return
        b.close()
        with lock:
            if MODE == "naive":
                if count_fail(fail_name, cid, now) >= L:
                    ban_name[cid] = now + BAN; fail_name[cid] = []
                    S["identity_penalties"] += 1
                    log(f"   >> naive BANS name '{cid}' for {BAN:.0f}s", force=True)
            elif MODE == "reputation":
                rep[cid] = max(0.0, trust(cid, now) - REP_PENALTY); rep_t[cid] = now
                S["identity_penalties"] += 1
            elif MODE == "ipban":
                if count_fail(ipfail, src, now) >= L:
                    ban_src[src] = now + BAN; ipfail[src] = []
                    log(f"   >> ipban BANS source {src} for {BAN:.0f}s", force=True)
        log(f"[gateway/{MODE}] bad login '{cid}' from {src} (forwarded to broker, rejected)")
        client.sendall(braw or DENY); client.close()
    except Exception as e:
        log(f"[gateway] error from {addr}: {e}", force=True)
        try: client.close()
        except OSError: pass


if __name__ == "__main__":
    if MODE not in ("none", "naive", "reputation", "ipban", "raise"):
        sys.exit("MODE must be none|naive|reputation|ipban|raise")
    threading.Thread(target=writer, daemon=True).start()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", LISTEN_PORT)); srv.listen(1024)
    log(f"[gateway] mode={MODE} label={LABEL} L={L} ban={BAN:.0f}s throttle={THROTTLE:.0f}s "
        f"-> broker {BROKER_HOST}:{BROKER_PORT}", force=True)
    while True:
        c, a = srv.accept()
        threading.Thread(target=handle, args=(c, a), daemon=True).start()
