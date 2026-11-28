FROM eclipse-mosquitto:2
COPY config/mosquitto.conf /mosquitto/config/mosquitto.conf
USER root
RUN mosquitto_passwd -c -b /mosquitto/config/passwd sensor-01 secret123 \
 && mosquitto_passwd -b /mosquitto/config/passwd monitor watch123 \
 && chown mosquitto:mosquitto /mosquitto/config/passwd \
 && chmod 600 /mosquitto/config/passwd
USER mosquitto
