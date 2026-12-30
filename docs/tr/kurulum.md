# Kurulum

[English](../en/installation.md)

Önce demoyu açın, paneli tanıyın, sonra kendi evinize bağlayın. Demo hiçbir cihaza dokunmaz.

## 1. Demo: benzetilmiş ev

Yalnızca Docker varsa:

```bash
docker run --rm -p 127.0.0.1:5253:5253 -e KALE_DEMO=true -e KALE_LISTEN=0.0.0.0:5253 ghcr.io/microbiorna/kale-brain
```

Panel: <http://127.0.0.1:5253>. Demo parola sormaz ve bu komutla yalnızca bu makineden açılır. "Canlı senaryo" bölümünden bir saldırı başlatın. Ev saate göre yaşar: gece görmek için `-e KALE_DEMO_HOUR=3`, herkes dışarıdayken görmek için 15 ekleyin.

Kaynak kodundan `docker compose up -d` aynı imajı derler. Rust ve Bun kuruluysa `./scripts/dev-up.sh` demoyu doğrudan başlatır; `--background` eklerseniz terminal size kalır, `./scripts/dev-down.sh` durdurur.

Sürüm arşivleri, çalıştıkları makinede ne derleyici ne internet ister. İçlerinde amd64 ve arm64 için program ya da Docker imajı bulunur. Onları `./scripts/build-release.sh` üretir, kullanımı [kendi README dosyalarında](../../deploy/release/README.md) anlatılır.

## 2. KALE'yi nereye kurmalı?

KALE, yalnızca görebildiği trafiği değerlendirir. Seçenekler, iyiden zayıfa:

| Yer | Ne görür | Engelleme |
|---|---|---|
| Linux tabanlı router'ın kendisi veya önündeki köprü | Bütün trafik | `nftables` doğrudan |
| Ayna (mirror/SPAN) portuna bağlı sunucu | Bütün trafik | Router'a SSH ile `nft` |
| Ağdaki herhangi bir sunucu (Unraid, mini PC) | ARP ve DHCP gibi yayınlar, bu sunucuya ve sanal makinelerine gelen giden her şey. Evin DNS sunucusu da oradaysa sorulan bütün adlar | AdGuard Home veya Unbound ile DNS düzeyinde |

Üçüncü seçenekte KALE, bu sunucuya uğramayan sızdırma ve taramaları göremez; sensör, kamera ve radyo tarafı eksiksiz çalışır. En ucuz iyileştirme, ayna portu olan bir anahtardır (switch).

## 3. Yapılandırma

Unraid'de ve `KALE_INIT=true` verilen her yerde ilk yapılandırmayı KALE kendisi yazar: ağ kartını ve ağ geçidini bulur, geçidi ve kendi sunucusunu korumaya alır, yalnızca izler. Geri kalan her şey de dosyada durur, açılmaya hazırdır. Var olan bir dosyayı asla değiştirmez.

Kaynak kodundan, elle:

```bash
cp config/kale.example.toml config/kale.toml
umask 077
openssl rand -base64 24 > config/secrets/mqtt_password
```

`config/kale.toml` içinde sırayla:

1. **`[house]`**: saat dilimi ve gece saatleri.
2. **`[[zones]]`**: odalar, 1200 x 760 birimlik bir plan üzerinde dikdörtgen olarak.
3. **`[[devices]]`**: en azından router, KALE'nin kendisi ve kendi bilgisayarınız. Bu üçüne `trust = "admin"` yazın: hiçbir koşulda engellenmezler. KALE, yönetici cihazı tanımlanmadan güvenlik duvarına dokunmayı reddeder.
4. Kullandığınız bağlantılar: `[mqtt]`, `[home_assistant]`, `[[cameras]]`, `[network]`. Kullanmadığınız bölümü silin.

Listede olmayan cihazlar kaybolmaz: KALE onları ağda görünce panele "tanınmayan" olarak ekler. Panelden ad, tür ve oda verebilirsiniz. Sonradan dosyaya eklerseniz aynı cihaz olarak kalır ve KALE onun hakkında öğrendiklerini korur.

KALE bir cihazı donanım adresinden (`mac`) tanır:

- Telefonlar ve Mac'ler her ağ için bir adres uydurur ve onu değiştirebilir. Ev ağınız için sabit olanı seçin (iOS ve macOS: Özel Wi-Fi Adresi, Sabit), yoksa bilgisayarınız bir gün yeniden yabancı olur.
- Kendi adresi olan konteynerler (Unraid'de `br0` üzerindekiler gibi) sunucunun donanım adresini paylaşır. Onları ayırmak için listeye yalnızca `ip` ile ekleyin, `mac` yazmayın.

`trust` hem dosyadan hem panelden değiştirilebilir; sonraki karar geçerlidir. `admin` yapılan cihaz, o an engelliyse bile hemen serbest kalır.

Dosyayı denetleyin:

```bash
COMPOSE_PROFILES=live docker compose run --rm --build kale check-config
```

Yazım hataları sessizce geçilmez; tanınmayan her alan hata verir.

## 4. Çalıştırma

### Docker (Linux)

Bu komut yalnızca izler. Yapılandırmasını ilk açılışta kendisi yazar, güvenlik duvarını değiştirme izni yoktur:

```bash
docker run -d --name kale-brain --network host --restart unless-stopped --user 0:0 \
  --read-only --tmpfs /tmp --cap-drop ALL --cap-add NET_RAW --cap-add DAC_OVERRIDE --cap-add FOWNER \
  -v kale-config:/etc/kale -v kale-data:/var/lib/kale -e KALE_CONFIG=/etc/kale/kale.toml \
  -e KALE_INIT=true -e KALE_LISTEN=0.0.0.0:5253 ghcr.io/microbiorna/kale-brain
```

İlk açılış bir giriş bağlantısı yazar:

```bash
docker logs kale-brain
```

Bağlantı bir kez yazılır. Anahtarı sonradan görmek için: `docker exec kale-brain kaled token`. Yapılandırma `kale-config` biriminde durur; `docker exec kale-brain kaled check-config` denetler, `docker restart kale-brain` uygular.

Kaynak kodunda bir Compose dosyası da var; içinde MQTT aracısı (broker) ve nftables için gereken yetkiler hazır:

```bash
COMPOSE_PROFILES=live docker compose up -d --build
```

Kalıcı yapmak için `.env` içindeki `COMPOSE_PROFILES=demo` satırını `live` yapın. MQTT aracınız yoksa `live,mqtt` yazın; parola `config/secrets/mqtt_password` dosyasından okunur, kullanıcı adı `kale`'dir.

### Unraid

1. Sunucunun terminalinde:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/microbiorna/unraid-templates/main/kale-brain.xml -o /boot/config/plugins/dockerMan/templates-user/my-kale-brain.xml
   ```

2. Docker sekmesinde "Add Container", ardından `kale-brain` şablonu, ardından "Apply". Doldurulacak bir alan yok.
3. Panelin adresi ve giriş bağlantısı konteynerin günlüğünde yazar.
4. İlk açılış `/mnt/user/appdata/kale-brain/config/kale.toml` dosyasını yazdı. İçinde `my-computer` bölümünü bulun, `#` işaretlerini kaldırın, kendi bilgisayarınızın donanım adresini yazıp konteyneri yeniden başlatın. Home Assistant, MQTT, kameralar ve Ollama aynı dosyada hazırdır; parolalar `/mnt/user/appdata/kale-brain/secrets/` klasörüne, her biri ayrı dosyaya konur.

KALE izler ve hiçbir şeyi engellemez: sürücü `dry-run`'dır ve konteynerin güvenlik duvarını değiştirme izni yoktur. **Profile** `true` ise benzetilmiş evi başlatır. Bu sunucuda `nftables` sürücüsünü kullanmak için "Extra Parameters" alanına `--cap-add=NET_ADMIN` ekleyin. Bu, ancak evin trafiği bu sunucudan geçiyorsa işe yarar; başka yerdeki bir router için 6. bölüme bakın.

### Docker olmadan (systemd)

`infra/systemd/kaled.service` dosyasının başındaki komutları izleyin. Servis kendi kullanıcısıyla çalışır, yalnızca ham soket ve güvenlik duvarı yetkisi alır.

## 5. Bağlantılar

### Home Assistant

1. Home Assistant'ta profilinizin **Güvenlik** sekmesinden uzun ömürlü erişim anahtarı oluşturun.
2. Sırların durduğu klasörde `ha_token` dosyasına tek satır olarak yazın: `config/secrets/`, Unraid'de `/mnt/user/appdata/kale-brain/secrets/`.
3. `[home_assistant] url = "http://<adres>:8123"`.
4. Cihazların `aliases` listesine varlık kimliğini (entity id) ekleyin: `"binary_sensor.front_door"`, `"lock.front_door"`.

KALE durum değişikliklerini dinler, kapı kilitleme ve siren için servis çağırır. `person.` varlıkları evde kimin olduğunu belirler.

### MQTT ve Zigbee2MQTT

`[mqtt]` bölümünü doldurmak yeterlidir. Cihaz listesi Zigbee2MQTT'den kendiliğinden alınır; kapı sensörü, hareket sensörü veya duman dedektörü gibi türler çıkarılır. Plana yerleştirmek için panelde oda seçin ya da `kale.toml` içinde `aliases` alanına Zigbee2MQTT'deki adı yazın. Sinyal boğma tespiti `linkquality` değerini kullanır; bu değer Zigbee2MQTT'de varsayılan olarak yayınlanır.

### Kameralar

- Akış **H.264 veya MJPEG** olmalıdır. H.265 çözülmez.
- Alt akışı (sub-stream) kullanın: 640x360, saniyede 4 kare yeterlidir.
- Adresi bilmiyorsanız: `kaled discover-cameras`. RTSP adresi yerine `onvif = "http://.../onvif/device_service"` yazarsanız KALE akışı kendisi sorar.
- `door` alanı kapının görüntüdeki yerini verir. Zorla giriş tespiti buna dayanır.
- `private_zones` ile verilen alanlar (komşu penceresi gibi) her zaman kararır.

### Ağ

`interface` alanına evin trafiğini gören arabirimi yazın (router'da köprü, ayna portunda o ağ kartı). `gateway` ve `[network.pinned]` ağ geçidinin gerçek MAC adresini sabitler; ARP zehirlemesi buna göre anlaşılır. `decoys` alanına hiçbir cihaza ait olmayan bir iki adres yazın: dokunan cihaz şüphelidir.

### Wi-Fi radyosu (isteğe bağlı)

Monitör kipini destekleyen bir USB adaptörle:

```bash
sudo iw dev wlan1 interface add wlan1mon type monitor
```

```bash
sudo ip link set wlan1mon up
```

Sonra `monitor_interface = "wlan1mon"`. Böylece bağlantı düşürme (deauth) saldırıları ve sahte erişim noktaları görülür. Arabirim, evdeki ağın kanalında durmalıdır.

### Sensörlerden doğrudan veri (isteğe bağlı)

ESP32 gibi sensörler, yalnızca veri teslim edebilen ayrı bir anahtar kullanır: `kaled token --sensor`.

| Adres | Gövde |
|---|---|
| `POST /api/ingest/wifi` | Ham 802.11 yönetim çerçevesi (radiotap başlığı olabilir) |
| `POST /api/ingest/ble` | `{"address":"aa:bb:cc:dd:ee:ff","rssi":-61,"data":"1eff4c00..."}` |
| `POST /api/ingest/audio/<cihaz>` | 16 kHz, tek kanal, 16 bit PCM, en az 250 ms |

Sese örnek (Linux, USB mikrofon). Ses bellekte sınıflandırılır ve hemen silinir; konuşma hiçbir zaman saklanmaz:

```bash
while arecord -q -f S16_LE -r 16000 -c 1 -d 1 -t raw | curl -ks --data-binary @- -H "Authorization: Bearer $KALE_SENSOR_TOKEN" https://192.168.1.5:5253/api/ingest/audio/mic-hall; do :; done
```

### Bildirimler (isteğe bağlı)

`[notify]` altında Home Assistant mobil uygulaması, Matrix odası veya webhook. Webhook gövdesi HMAC-SHA256 ile imzalanır (`secret`).

### Yerel görüntü-dil modeli (isteğe bağlı)

Ollama kuruluysa `[vision.ollama]` ile bir görüntü modeli ikinci görüş verir. Model zorla giriş kararını silemez, yalnızca güveni değiştirir.

## 6. Müdahaleyi açma

KALE `driver = "dry-run"` ile başlar: ne yapacağını gösterir, hiçbir şeyi değiştirmez. Bu bütün ev için geçerlidir: hiçbir cihaz engellenmez, hiçbir kapı kilitlenmez, siren çalmaz, bölümleri dolu olsa bile AdGuard Home ve Unbound'a dokunulmaz. Panel ve bildirimler bunun bir deneme olduğunu yazar.

`driver = "none"` ağa dokunmaz ama kapıları kilitler ve sireni çalar.

1. **En az bir hafta böyle çalıştırın.** Davranış DNA'sı bir cihazı en az 24 saat ve 240 dakikalık trafikten sonra tanımaya başlar.
2. Yanlış alarm varsa panelden "Yanlış alarm" olarak kapatın; aynı zincir bir dahaki sefere daha güçlü kanıt ister.
3. `kaled drill` komutuyla kuralların dört senaryoyu yakaladığını görün.
4. Sonra sürücüyü seçin: KALE router'daysa `nftables`. Router ayrıysa SSH ile:

```toml
[enforcement]
driver = "nftables"
command_prefix = ["ssh", "-i", "/run/secrets/router_key", "-o", "BatchMode=yes", "-o", "UserKnownHostsFile=/etc/kale/known_hosts", "root@192.168.1.1"]
```

Router'a erişemiyorsanız `driver = "none"` ile yalnızca DNS engelleme (`[enforcement.adguard]` veya `[enforcement.unbound]`) kullanılabilir. DNS engelleme, doğrudan IP adresine bağlanan bir cihazı durdurmaz.

Her otomatik engel süreli olur ve çekirdekte de kendi zaman aşımıyla durur: KALE çökse bile engel kalkar.

## 7. TLS

`tls = "self-signed"` ilk açılışta bir sertifika üretir; tarayıcı bir kez uyarır. Kendi sertifikanız varsa `tls = { files = { cert = "...", key = "..." } }`.

## 8. Yedek ve güncelleme

Yedeklenecek tek şey veri klasörüdür (`/var/lib/kale`): anahtarlar, defter, öğrenilen davranışlar ve şifreli klipler. Anahtar klasörü (`keys/`) olmadan klipler açılamaz.

Unraid güncellemeyi kendisi bulur. Yukarıdaki Docker komutuyla kurduysanız `docker pull ghcr.io/microbiorna/kale-brain`, `docker rm -f kale-brain`, sonra yine aynı komut. Kaynak kodundan:

```bash
git pull && COMPOSE_PROFILES=live docker compose up -d --build
```

Yenilikler [CHANGELOG.md](../../CHANGELOG.md) içinde (İngilizce).
