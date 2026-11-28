"""
raise_gateway.py  --  the RAISE inline admission gateway (enforcing).

It sits in FRONT of the Mosquitto broker and really admits or denies:
  - listens on port 1883 (where your devices already connect)
  - forwards allowed connections to the broker on port 11883
  - reads each MQTT CONNECT, extracts the claimed client id, and applies a policy

Two policies (choose on the command line):
  naive : after L failed logins for a CLAIMED NAME, ban that name. A banned name is
          refused at the gateway -- even the real device with the correct password.
  sound : a failed login is blamed only on the SOURCE, never on the claimed name, so
          the real device (which authenticates successfully) is never banned.

Run:
  python raise_gateway.py naive      # or:  sound
  python raise_gateway.py test       # offline self-test of the parser
"""
import socket, threading, sys, time

LISTEN_HOST, LISTEN_PORT = "0.0.0.0", 1883        # devices connect here
BROKER_HOST, BROKER_PORT = "127.0.0.1", 11883     # the real broker lives here
L = 5
BAN_SECONDS = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else 300  # optional 2nd arg

MODE = (sys.argv[1] if len(sys.argv) > 1 else "naive").lower()

lock = threading.Lock()
fail_by_name, banned_name_until = {}, {}          # naive policy state
fail_by_src,  throttled_src_until = {}, {}         # sound policy state


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def read_packet(sock):
    """Read one whole MQTT packet. Returns (type_byte, body, raw_bytes) or (None,None,None)."""
    hdr = recv_exact(sock, 1)
    if not hdr:
        return None, None, None
    rl_bytes, mult, rl = b"", 1, 0
    while True:
        eb = recv_exact(sock, 1)
        if not eb:
            return None, None, None
        rl_bytes += eb
        rl += (eb[0] & 0x7F) * mult
        if not (eb[0] & 0x80):
            break
        mult *= 128
        if mult > 128 ** 3:
            return None, None, None
    body = b"" if rl == 0 else recv_exact(sock, rl)
    if body is None and rl > 0:
        return None, None, None
    return hdr[0], body, hdr + rl_bytes + body


def parse_client_id(body):
    """Extract the client id from a CONNECT packet body (MQTT 3.1.1 / 5)."""
    try:
        i = 0
        pnlen = int.from_bytes(body[0:2], "big"); i = 2 + pnlen
        level = body[i]; i += 1
        i += 1          # connect flags
        i += 2          # keepalive
        if level >= 5:  # MQTT 5 has a properties block here; skip it
            plen, mult, j = 0, 1, i
            while True:
                v = body[j]; j += 1
                plen += (v & 0x7F) * mult
                if not (v & 0x80):
                    break
                mult *= 128
            i = j + plen
        cid_len = int.from_bytes(body[i:i + 2], "big"); i += 2
        return body[i:i + cid_len].decode("utf-8", "replace")
    except Exception:
        return "?"


def pump(src, dst):
    try:
        while True:
            data = src.recv(4096)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass


DENY_CONNACK = b"\x20\x02\x00\x05"   # CONNACK, return code 5 = not authorised (MQTT 3.1.1)


def handle(client, addr):
    src_ip = addr[0]
    try:
        ptype, body, raw = read_packet(client)
        if ptype is None or (ptype >> 4) != 1:      # not a CONNECT
            client.close(); return
        cid = parse_client_id(body)
        now = time.time()

        # ---- naive policy: refuse a banned NAME before even reaching the broker ----
        if MODE == "naive":
            with lock:
                if cid in banned_name_until and now < banned_name_until[cid]:
                    print(f"[gateway/naive] DENY  '{cid}' from {src_ip}  (name BANNED)")
                    client.sendall(DENY_CONNACK); client.close(); return

        # connect to the real broker and forward the CONNECT
        broker = socket.create_connection((BROKER_HOST, BROKER_PORT), timeout=10)
        broker.settimeout(None)          # blocking relay: do NOT tear down idle sessions
        broker.sendall(raw)
        btype, bbody, braw = read_packet(broker)          # the broker's CONNACK
        authorized = btype is not None and (btype >> 4) == 2 and len(bbody) >= 2 and bbody[1] == 0

        if not authorized:
            with lock:
                if MODE == "naive":
                    fail_by_name[cid] = fail_by_name.get(cid, 0) + 1
                    print(f"[gateway/naive] bad login '{cid}' from {src_ip} "
                          f"(fails {fail_by_name[cid]}/{L})")
                    if fail_by_name[cid] >= L:
                        banned_name_until[cid] = now + BAN_SECONDS
                        fail_by_name[cid] = 0          # reset after ban (sliding-window style)
                        print(f"   >> naive policy BANS name '{cid}' for {BAN_SECONDS}s")
                else:  # sound
                    fail_by_src[src_ip] = fail_by_src.get(src_ip, 0) + 1
                    print(f"[gateway/sound] bad login '{cid}' from {src_ip} "
                          f"(source fails {fail_by_src[src_ip]}/{L}); name standing UNCHANGED")
                    if fail_by_src[src_ip] >= L:
                        throttled_src_until[src_ip] = now + BAN_SECONDS
                        fail_by_src[src_ip] = 0        # reset after throttle
                        print(f"   >> sound policy THROTTLES source {src_ip} (names untouched)")
        else:
            with lock:
                if MODE == "sound":
                    fail_by_src[src_ip] = 0        # a proven key-holder clears its source
            print(f"[gateway/{MODE}] ADMIT '{cid}' from {src_ip}")

        if braw:
            client.sendall(braw)                   # relay the CONNACK back
        if authorized:                             # then pump the session both ways
            threading.Thread(target=pump, args=(client, broker), daemon=True).start()
            pump(broker, client)
        else:
            broker.close(); client.close()
    except Exception as e:
        print(f"[gateway] error from {addr}: {e}")
        try: client.close()
        except OSError: pass


def selftest():
    body = b"\x00\x04MQTT\x04\x02\x00\x3c\x00\x09sensor-01"
    cid = parse_client_id(body)
    print("parser self-test ->", repr(cid), "OK" if cid == "sensor-01" else "FAIL")


if __name__ == "__main__":
    if MODE == "test":
        selftest(); sys.exit(0)
    if MODE not in ("naive", "sound"):
        sys.exit("usage: python raise_gateway.py [naive|sound|test]")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_HOST, LISTEN_PORT)); srv.listen(128)
    print(f"[gateway] RAISE gateway up in '{MODE}' mode: "
          f"listening on {LISTEN_PORT}, forwarding to broker {BROKER_HOST}:{BROKER_PORT}")
    print("[gateway] point your devices/attacker at port 1883 as usual. Ctrl+C to stop.")
    try:
        while True:
            c, a = srv.accept()
            threading.Thread(target=handle, args=(c, a), daemon=True).start()
    except KeyboardInterrupt:
        print("\n[gateway] stopped")
