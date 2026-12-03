FROM eclipse-mosquitto:2.0
COPY mosquitto.conf /mosquitto/config/mosquitto.conf
# bake a known test credential for the device "sensor-01" and fix file perms
RUN mosquitto_passwd -b -c /mosquitto/config/passwd sensor-01 S3nsor_pw_01 \
 && chown mosquitto:mosquitto /mosquitto/config/passwd \
 && chmod 0700 /mosquitto/config/passwd
