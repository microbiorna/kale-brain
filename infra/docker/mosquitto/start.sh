#!/bin/sh
# Turns the shared secret into the broker's password file. The password never appears in a
# process list. The broker itself gives up root as soon as it has opened its files.
set -eu
secret=${MQTT_PASSWORD_FILE:-/run/secrets/mqtt_password}
if [ ! -s "$secret" ]; then
  echo "write the broker password into config/secrets/mqtt_password first" >&2
  exit 1
fi
umask 077
printf '%s:%s\n' "${MQTT_USER:-kale}" "$(head -n 1 "$secret")" > /run/mosquitto/passwd
mosquitto_passwd -U /run/mosquitto/passwd
chown mosquitto: /run/mosquitto /run/mosquitto/passwd
exec mosquitto -c /etc/mosquitto/kale.conf
