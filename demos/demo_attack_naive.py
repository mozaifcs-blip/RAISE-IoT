"""
demo_attack_naive.py
--------------------
Shows the core vulnerability behind the RAISE-IoT paper.

A NAIVE security guard bans an IDENTITY after N failed logins.
We show that an attacker who does NOT know the password can abuse this
rule to lock out the REAL device, just by knowing its name.
"""

FAIL_THRESHOLD = 5     # ban an identity after this many failed logins
BAN_SECONDS    = 60    # how long the ban lasts

CREDENTIALS = {"sensor-01": "secret123"}   # the real device's real password

fail_count   = {}      # identity -> recent failed logins
banned_until = {}      # identity -> time the ban lifts


def naive_gateway(identity, password, who, now):
    # 1. Is this identity banned right now?
    if identity in banned_until and now < banned_until[identity]:
        print(f"   [{who:12}] REFUSED  -> '{identity}' is BANNED")
        return "banned"
    # 2. Correct password?
    if CREDENTIALS.get(identity) == password:
        fail_count[identity] = 0
        print(f"   [{who:12}] ALLOWED  -> connected as '{identity}'")
        return "ok"
    # 3. Wrong password -> THE FLAW: the failure is blamed on the identity,
    #    not on whoever actually sent it.
    fail_count[identity] = fail_count.get(identity, 0) + 1
    print(f"   [{who:12}] bad password for '{identity}'  "
          f"(failures {fail_count[identity]}/{FAIL_THRESHOLD})")
    if fail_count[identity] >= FAIL_THRESHOLD:
        banned_until[identity] = now + BAN_SECONDS
        print(f"                !! naive rule now BANS '{identity}' for {BAN_SECONDS}s")
    return "badpass"


now = 1000
print("PHASE 1  normal operation")
naive_gateway("sensor-01", "secret123", "real device", now)

print("\nPHASE 2  attack: a stranger floods wrong passwords as 'sensor-01'")
print("         (the attacker does NOT know the password)")
for i in range(FAIL_THRESHOLD):
    now += 1
    naive_gateway("sensor-01", f"guess{i}", "attacker", now)

print("\nPHASE 3  the real device returns with its CORRECT password")
now += 1
result = naive_gateway("sensor-01", "secret123", "real device", now)

print("\n" + "=" * 60)
if result == "banned":
    print("RESULT:  The REAL device is LOCKED OUT, with the right password.")
    print("         The attacker never knew the password - only the name.")
    print("         The defence meant to stop attackers blocked the victim.")
else:
    print("RESULT:  Device still allowed.")
print("=" * 60)
