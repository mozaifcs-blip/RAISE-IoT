"""
measure_availability.py  --  Block C: MEASURE victim availability under live attack.

Run with the broker (port 11883) and the gateway (port 1883) already running.
It is its own attacker AND its own probe (raw MQTT, no external library):
  - floods the gateway as 'sensor-01' with WRONG passwords, and
  - every 2 s opens a real MQTT connection as 'sensor-01' with the CORRECT password
    and checks the CONNACK return code (0 = the device got in).

Usage (label matches the running gateway mode):
    python measure_availability.py naive
    python measure_availability.py sound
"""
import sys, time, socket, threading, csv, os

MODE = (sys.argv[1] if len(sys.argv) > 1 else "naive").lower()
HOST, PORT = "localhost", 1883
DURATION, ATTACK_GAP, PROBE_GAP = 60.0, 0.3, 2.0
USER, CORRECT, WRONG = "sensor-01", "secret123", "WRONG-password"
CLIENT_ID = "sensor-01"

stop = threading.Event()
attacks = {"n": 0}


def _remlen(n):
    out = b""
    while True:
        b = n % 128; n //= 128
        if n: b |= 0x80
        out += bytes([b])
        if not n: break
    return out


def mqtt_connect(client_id, user, pw):
    def s(x):
        b = x.encode(); return len(b).to_bytes(2, "big") + b
    payload = s(client_id) + s(user) + s(pw)
    vh = s("MQTT") + bytes([4]) + bytes([0xC2]) + (60).to_bytes(2, "big")  # 0xC2 = user+pass+clean
    rem = vh + payload
    return bytes([0x10]) + _remlen(len(rem)) + rem


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        c = sock.recv(n - len(data))
        if not c: return None
        data += c
    return data


def connack_rc(sock):
    b1 = recv_exact(sock, 1)
    if not b1: return None
    rl, mult = 0, 1
    while True:
        eb = recv_exact(sock, 1)
        if not eb: return None
        rl += (eb[0] & 0x7F) * mult
        if not (eb[0] & 0x80): break
        mult *= 128
    body = recv_exact(sock, rl) if rl else b""
    if (b1[0] >> 4) != 2 or body is None or len(body) < 2:
        return None
    return body[1]        # 0 = accepted; 5 = not authorised


def attacker():
    while not stop.is_set():
        try:
            s = socket.create_connection((HOST, PORT), timeout=4); s.settimeout(4)
            s.sendall(mqtt_connect(CLIENT_ID, USER, WRONG))
            connack_rc(s); s.close(); attacks["n"] += 1
        except Exception:
            pass
        stop.wait(ATTACK_GAP)


def probe():
    try:
        s = socket.create_connection((HOST, PORT), timeout=4); s.settimeout(4)
        s.sendall(mqtt_connect(CLIENT_ID, USER, CORRECT))
        rc = connack_rc(s)
        try: s.close()
        except Exception: pass
        return rc == 0
    except Exception:
        return False


print(f"[measure] mode={MODE}  duration={DURATION:.0f}s  (broker + gateway must be running)")
threading.Thread(target=attacker, daemon=True).start()
time.sleep(0.5)

ok = tot = 0
t0 = time.time()
while time.time() - t0 < DURATION:
    up = probe(); tot += 1; ok += 1 if up else 0
    print(f"  t={time.time()-t0:5.1f}s  device {'UP  ' if up else 'DOWN'}   running avail={ok/tot*100:5.1f}%")
    time.sleep(PROBE_GAP)
stop.set(); time.sleep(0.3)

avail = ok / tot * 100 if tot else 0
print(f"\n[measure] mode={MODE}:  victim availability = {avail:.1f}%  "
      f"({ok}/{tot} probes succeeded), {attacks['n']} attack attempts sent")
newfile = not os.path.exists("C_availability_measured.csv")
with open("C_availability_measured.csv", "a", newline="") as f:
    w = csv.writer(f)
    if newfile:
        w.writerow(["mode", "availability_pct", "probes_ok", "probes_total", "attacks"])
    w.writerow([MODE, f"{avail:.1f}", ok, tot, attacks["n"]])
print("[measure] wrote a row to C_availability_measured.csv")
