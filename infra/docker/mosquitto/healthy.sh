#!/bin/sh
# The broker is well when it accepts a message from somebody who knows the password.
set -eu
exec mosquitto_pub -h 127.0.0.1 -u "${MQTT_USER:-kale}" \
  -P "$(head -n 1 "${MQTT_PASSWORD_FILE:-/run/secrets/mqtt_password}")" -t kale/health -m ok
