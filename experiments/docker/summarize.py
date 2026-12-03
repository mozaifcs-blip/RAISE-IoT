"""Print and save the v1.1 results table from data/avail_*.csv and data/gw_*.json."""
import csv, glob, json, os, sys

rows = []
for g in sorted(glob.glob("data/gw_*.json")):
    label = os.path.basename(g)[3:-5]
    gw = json.load(open(g))
    av = f"data/avail_{label}.csv"
    if os.path.exists(av):
        r = list(csv.DictReader(open(av)))
        up = sum(int(x["victim_up"]) for x in r); n = len(r)
        avail = f"{100.0 * up / n:.1f}% ({up}/{n})" if n else "n/a"
        probes = n
    else:
        avail, probes = "n/a", 0
    attacker_attempts = gw["attempts"] - probes
    rows.append(dict(label=label, mode=gw["mode"], availability=avail,
                     attacker_attempts=attacker_attempts,
                     attacker_reached_broker=gw["broker_rejected"],
                     denied_at_gateway=gw["denied_at_gateway"],
                     silent_drops=gw["silent_drops"],
                     identity_penalties=gw["identity_penalties"],
                     replays_rejected=gw["replays_rejected"],
                     throttle_events=gw["throttle_events"]))

if not rows:
    sys.exit("no results in data/ yet")
cols = list(rows[0].keys())
w = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in cols}
print("  ".join(c.ljust(w[c]) for c in cols))
for r in rows:
    print("  ".join(str(r[c]).ljust(w[c]) for c in cols))
with open("data/summary.csv", "w", newline="") as f:
    wr = csv.DictWriter(f, fieldnames=cols); wr.writeheader(); wr.writerows(rows)
print("\n[RESULT] wrote data/summary.csv")
