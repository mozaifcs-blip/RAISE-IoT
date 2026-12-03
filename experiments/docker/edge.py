"""
edge.py -- attacker and legitimate device client for the v1.1 experiments.

ROLE=both      attacker and legitimate device in ONE container (shared address, the NAT case)
ROLE=victim    legitimate device only (distinct-address and Sybil topologies)
ROLE=attacker  attacker only (scale with `docker compose --scale attacker=N`)

Credential style follows the gateway mode:
  raise    -> device sends a fresh proof "<ts>.<nonce>:HMAC(k, id|<ts>.<nonce>)";
              attacker has no key and sends a forged tag (or replays a captured proof).
  others   -> device sends its broker password; attacker sends a wrong password.

STRATEGY (attacker):
  flood   ATTACK_RATE attempts per second
  burst   L attempts back to back, then sleep BURST_GAP seconds (minimum-rate lockout)
  replay  resend the most recent valid proof observed on the wire (raise only)

The victim probes every PROBE_INTERVAL s and writes data/avail_<LABEL>.csv.
"""
import socket, threading, time, os, csv, hmac, hashlib, secrets, random

GW        = os.environ.get("GATEWAY_HOST", "gateway")
PORT      = int(os.environ.get("GATEWAY_PORT", "1883"))
ROLE      = os.environ.get("ROLE", "both")
MODE      = os.environ.get("MODE", "naive").lower()
LABEL     = os.environ.get("LABEL", MODE)
VICTIM    = os.environ.get("VICTIM_ID", "sensor-01")
GOOD_PW   = os.environ.get("VICTIM_PW", "S3nsor_pw_01")
BAD_PW    = os.environ.get("WRONG_PW", "wrongpass")
KEY       = bytes.fromhex(os.environ["DEVICE_KEY"])
STRATEGY  = os.environ.get("STRATEGY", "flood")
RATE      = float(os.environ.get("ATTACK_RATE", "10"))
L         = int(os.environ.get("L", "5"))
BURST_GAP = float(os.environ.get("BURST_GAP", "61"))
DURATION  = float(os.environ.get("DURATION", "60"))
PROBE     = float(os.environ.get("PROBE_INTERVAL", "2"))
START_DELAY = float(os.environ.get("START_DELAY", "3"))

stop = threading.Event()
captured = {"cred": None}
sent = {"n": 0, "answered": 0}
slock = threading.Lock()


def _s(x):
    b = x.encode(); return len(b).to_bytes(2, "big") + b


def _varint(n):
    out = b""
    while True:
        d = n % 128; n //= 128
        if n: d |= 0x80
        out += bytes([d])
        if not n: return out


def connect_pkt(pw):
    rem = b"\x00\x04MQTT\x04\xC2\x00\x3c" + _s(VICTIM) + _s(VICTIM) + _s(pw)
    return b"\x10" + _varint(len(rem)) + rem


def proof():
    n = f"{int(time.time())}.{secrets.token_hex(8)}"
    tag = hmac.new(KEY, f"{VICTIM}|{n}".encode(), hashlib.sha256).hexdigest()
    return f"{n}:{tag}"


def forged():
    return f"{int(time.time())}.{secrets.token_hex(8)}:{secrets.token_hex(32)}"


def attempt(pw, timeout=3):
    """Return (answered, accepted)."""
    try:
        s = socket.create_connection((GW, PORT), timeout=timeout)
        s.sendall(connect_pkt(pw))
        r = s.recv(4); s.close()
        if len(r) >= 4 and (r[0] >> 4) == 2:
            return True, r[3] == 0
        return False, False
    except Exception:
        return False, False


def wait_gateway(limit=60):
    t0 = time.time()
    while time.time() - t0 < limit:
        try:
            socket.create_connection((GW, PORT), timeout=2).close(); return True
        except OSError:
            time.sleep(1)
    return False


def attacker_cred():
    if MODE == "raise":
        if STRATEGY == "replay" and captured["cred"]:
            return captured["cred"]
        return forged()
    return BAD_PW


def fire():
    a, _ = attempt(attacker_cred(), timeout=1.5)
    with slock:
        sent["n"] += 1
        sent["answered"] += int(a)


def attacker():
    t0 = time.time()
    if STRATEGY == "burst":
        while not stop.is_set() and time.time() - t0 < DURATION:
            for _ in range(L):
                threading.Thread(target=fire, daemon=True).start(); time.sleep(0.05)
            stop.wait(BURST_GAP)
    else:
        gap = 1.0 / RATE
        nxt = time.time()
        while not stop.is_set() and time.time() - t0 < DURATION:
            threading.Thread(target=fire, daemon=True).start()
            nxt += gap
            stop.wait(max(0.0, nxt - time.time()))


def victim():
    rows, up, n = [], 0, 0
    t0 = time.time()
    while time.time() - t0 < DURATION:
        pw = proof() if MODE == "raise" else GOOD_PW
        _, ok = attempt(pw)
        if MODE == "raise":
            captured["cred"] = pw            # a passive eavesdropper records the proof once it has been used
        n += 1; up += int(ok)
        t = time.time() - t0
        rows.append((round(t, 2), int(ok)))
        print(f"[victim] t={t:5.1f}s  {'UP   (admitted)' if ok else 'DOWN (denied)'}", flush=True)
        time.sleep(max(0.0, PROBE - (time.time() - t0 - t)))
    os.makedirs("data", exist_ok=True)
    with open(f"data/avail_{LABEL}.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["t_s", "victim_up"]); w.writerows(rows)
    pct = 100.0 * up / n if n else 0.0
    print("=" * 70)
    print(f"[RESULT] R label={LABEL} mode={MODE} strategy={STRATEGY} availability={pct:.1f}% "
          f"({up}/{n} probes)", flush=True)


if __name__ == "__main__":
    if not wait_gateway():
        print("[edge] ERROR: gateway never came up"); raise SystemExit(1)
    time.sleep(START_DELAY + random.random() * PROBE)   # random probe phase
    if ROLE in ("both", "attacker"):
        at = threading.Thread(target=attacker, daemon=True); at.start()
    if ROLE in ("both", "victim"):
        victim()
        stop.set()
    else:
        at.join()
    time.sleep(2)
    if ROLE in ("both", "attacker"):
        print(f"[attacker] {LABEL}: sent {sent['n']} attempts, {sent['answered']} got a reply", flush=True)
