# real_device.py  --  the legitimate sensor, now with its password
import time, random
import paho.mqtt.client as mqtt

BROKER = "localhost"; PORT = 1883
DEVICE_ID = "sensor-01"
USERNAME  = "sensor-01"
PASSWORD  = "secret123"
TOPIC = "home/sensor-01/temperature"

def on_connect(client, userdata, flags, reason_code, properties):
    if reason_code == 0:
        print(f"[real device] connected OK as '{DEVICE_ID}'")
    else:
        print(f"[real device] CONNECTION REFUSED -> {reason_code}")

client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID)
client.username_pw_set(USERNAME, PASSWORD)
client.on_connect = on_connect
client.connect(BROKER, PORT, 60)
client.loop_start()

try:
    while True:
        temp = round(random.uniform(20, 30), 1)
        client.publish(TOPIC, temp)
        print(f"[real device] sent {temp} C  ->  {TOPIC}")
        time.sleep(2)
except KeyboardInterrupt:
    client.loop_stop(); client.disconnect()
    print("\n[real device] stopped")
