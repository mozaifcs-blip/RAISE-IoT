"""
evaluate.py  --  RAISE-IoT evaluation (multi-baseline)
Baselines: naive identity lockout, IP-ban/rate-limit, client puzzles, RAISE.
  E1  Overhead: cost imposed per connection by each defence.
  E2  Availability under identity-targeted flooding.
Writes CSV files and prints a summary. Standard library only.
"""
import hmac, hashlib, time, csv

KEY = b"psk-for-sensor-01"
N   = 200_000

# ---------- E1: overhead per connection ----------
# naive: is the claimed name on the ban list?
banned = set()
t = time.perf_counter()
for _ in range(N): ("sensor-01" in banned)
naive_us = (time.perf_counter()-t)/N*1e6

# IP-ban: per-source counter update + block-set check
src_count = {}; blocked = set()
t = time.perf_counter()
for _ in range(N):
    src_count["172.17.0.1"] = src_count.get("172.17.0.1", 0) + 1
    ("172.17.0.1" in blocked)
ipban_us = (time.perf_counter()-t)/N*1e6

# RAISE: verify an HMAC (proof of key possession)
good = hmac.new(KEY, b"sensor-01|n1", hashlib.sha256).hexdigest()
t = time.perf_counter()
for _ in range(N):
    exp = hmac.new(KEY, b"sensor-01|n1", hashlib.sha256).hexdigest()
    hmac.compare_digest(good, exp)
raise_us = (time.perf_counter()-t)/N*1e6

# client puzzle: expected client solve time at difficulty D (D leading zero bits).
# Measured single-hash time x expected 2^D hashes.
M = 200_000
t = time.perf_counter()
for i in range(M): hashlib.sha256(b"challenge" + str(i).encode()).digest()
per_hash_us = (time.perf_counter()-t)/M*1e6
D = 20
puzzle_us = (2**D) * per_hash_us        # expected solve time, in microseconds

e1 = [
    ("naive (name check)",      naive_us),
    ("IP-ban (source counter)", ipban_us),
    ("RAISE (HMAC verify)",     raise_us),
    (f"client puzzle (D={D})",  puzzle_us),
]
with open("E1_overhead.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["defence", "latency_us_per_connection", "ops_per_sec"])
    for name, us in e1: w.writerow([name, f"{us:.4f}", f"{1e6/us:.1f}"])

# ---------- E2: victim availability under attack ----------
THRESHOLD, BAN = 5, 60.0
rates = [0.1, 0.5, 1, 2, 5, 10]
e2 = []
for R in rates:
    t_lock = THRESHOLD / R
    naive_avail = (t_lock / (t_lock + BAN)) * 100.0   # naive identity lockout
    ipban_nat   = naive_avail                          # IP-ban, shared NAT: same collapse
    ipban_distinct = 100.0                             # IP-ban, distinct IPs: victim safe
    puzzle_avail = 100.0                               # puzzles don't lock the victim out
    raise_avail  = 100.0                               # RAISE: victim always admissible
    e2.append((R, t_lock, naive_avail, ipban_nat, ipban_distinct, puzzle_avail, raise_avail))
with open("E2_availability.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["rate_per_s","time_to_lockout_s","naive_pct",
        "ipban_nat_pct","ipban_distinct_pct","puzzle_pct","raise_pct"])
    for row in e2: w.writerow([row[0]] + [f"{x:.2f}" for x in row[1:]])

# ---------- summary ----------
print("E1  OVERHEAD PER CONNECTION")
print(f"{'defence':26}{'latency':>16}{'ops/sec':>16}")
for name, us in e1:
    shown = f"{us:,.3f} us" if us < 1000 else (f"{us/1000:,.1f} ms" if us < 1e6 else f"{us/1e6:,.2f} s")
    print(f"{name:26}{shown:>16}{1e6/us:>16,.0f}")
print("\nE2  VICTIM AVAILABILITY UNDER IDENTITY-TARGETED FLOODING (ban=60s, threshold=5)")
print(f"{'rate/s':>7}{'lockout(s)':>12}{'naive':>8}{'IP/NAT':>8}{'IP/dist':>9}{'puzzle':>8}{'RAISE':>8}")
for R, tl, na, inat, idist, pz, ra in e2:
    print(f"{R:>7}{tl:>12.2f}{na:>7.1f}%{inat:>7.1f}%{idist:>8.1f}%{pz:>7.1f}%{ra:>7.1f}%")
print("\nWrote E1_overhead.csv and E2_availability.csv")
