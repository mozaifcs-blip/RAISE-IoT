"""
attacker.py
-----------
A REAL attacker against the REAL Mosquitto broker.
It knows the device's NAME ('sensor-01') but NOT its password.
It floods wrong-password connection attempts, claiming to be sensor-01.

Watch the broker window: every attempt is refused ('not authorised'),
and the real device keeps publishing -- because stock Mosquitto has no
identity lockout. That is our baseline on real software.
"""
import time
import paho.mqtt.client as mqtt

TARGET_IDENTITY = "sensor-01"
ATTEMPTS = 10

def on_connect(client, userdata, flags, reason_code, properties):
    print(f"[attacker] claimed '{TARGET_IDENTITY}'  ->  broker replied: {reason_code}")

for i in range(ATTEMPTS):
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=TARGET_IDENTITY)
    c.username_pw_set(TARGET_IDENTITY, f"wrong-guess-{i}")
    c.on_connect = on_connect
    try:
        c.connect("localhost", 1883, 10)
        c.loop_start(); time.sleep(0.4); c.loop_stop(); c.disconnect()
    except Exception as e:
        print(f"[attacker] attempt {i} error: {e}")
    time.sleep(0.4)

print("[attacker] done -- sent 10 wrong-password attempts as 'sensor-01'")
