# Gizli değerler / secrets

Her dosyada tek satır olur ve hiçbiri git'e girmez. One line per file, none of them enters git.

| Dosya / file | Ne için / purpose |
|---|---|
| `mqtt_password` | MQTT kullanıcısı `kale` / MQTT user `kale` |
| `ha_token` | Home Assistant uzun ömürlü erişim anahtarı / long-lived access token |
| `camera_password` | RTSP / ONVIF |

```bash
umask 077
openssl rand -base64 24 > config/secrets/mqtt_password
```
