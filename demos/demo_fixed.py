"""
demo_fixed.py
-------------
The SAME gateway as demo_attack_naive.py, but made ATTRIBUTION-SOUND.

The one change that matters:
  A failed login is blamed on the SOURCE that actually sent it,
  never on the identity it merely CLAIMS to be.

So the attacker's own connection gets blocked, and the real device
-- coming from its own source with the right password -- is untouched.
"""

FAIL_THRESHOLD = 5     # block a SOURCE after this many failed logins
BLOCK_SECONDS  = 60    # how long that source stays blocked

CREDENTIALS = {"sensor-01": "secret123"}   # the real device's real password

fail_count    = {}     # SOURCE -> recent failed logins  (was: identity)
blocked_until = {}     # SOURCE -> time the block lifts   (was: identity)


def sound_gateway(identity, password, source, who, now):
    # 1. Is this SOURCE blocked right now?  (not the identity!)
    if source in blocked_until and now < blocked_until[source]:
        print(f"   [{who:12}] REFUSED  -> source {source} is BLOCKED")
        return "blocked"
    # 2. Correct password?
    if CREDENTIALS.get(identity) == password:
        fail_count[source] = 0
        print(f"   [{who:12}] ALLOWED  -> connected as '{identity}' from {source}")
        return "ok"
    # 3. Wrong password -> blame the SOURCE that sent it, not the claimed name.
    fail_count[source] = fail_count.get(source, 0) + 1
    print(f"   [{who:12}] bad password for '{identity}' from {source}  "
          f"(failures {fail_count[source]}/{FAIL_THRESHOLD})")
    if fail_count[source] >= FAIL_THRESHOLD:
        blocked_until[source] = now + BLOCK_SECONDS
        print(f"                -> sound rule BLOCKS the attacker's source {source}")
    return "badpass"


REAL_SRC = "10.0.0.5"      # the real device's address
ATTK_SRC = "10.0.0.99"     # the attacker's address

now = 1000
print("PHASE 1  normal operation")
sound_gateway("sensor-01", "secret123", REAL_SRC, "real device", now)

print("\nPHASE 2  attack: the stranger floods wrong passwords as 'sensor-01'")
for i in range(FAIL_THRESHOLD):
    now += 1
    sound_gateway("sensor-01", f"guess{i}", ATTK_SRC, "attacker", now)

print("\nPHASE 3  the real device returns with its CORRECT password")
now += 1
result = sound_gateway("sensor-01", "secret123", REAL_SRC, "real device", now)

print("\n" + "=" * 60)
if result == "ok":
    print("RESULT:  The real device STAYS CONNECTED.")
    print("         The attacker only blocked ITSELF, not the victim.")
    print("         The penalty fell on who actually misbehaved.")
else:
    print("RESULT:  Real device was refused -- fix did not hold.")
print("=" * 60)
