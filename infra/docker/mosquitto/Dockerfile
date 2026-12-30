# A small MQTT broker for houses that do not have one yet. Nobody gets in without a password.
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends mosquitto mosquitto-clients \
    && rm -rf /var/lib/apt/lists/*
COPY mosquitto.conf /etc/mosquitto/kale.conf
COPY --chmod=0755 start.sh healthy.sh /usr/local/bin/
VOLUME /var/lib/mosquitto
EXPOSE 1883
HEALTHCHECK --interval=30s --timeout=8s --start-period=10s CMD ["healthy.sh"]
CMD ["start.sh"]
