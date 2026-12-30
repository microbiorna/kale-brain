<div align="center">

<img src="docs/assets/icon.png" width="76" alt="">

# KALE-BRAIN

**Akıllı ev güvenliği ikiye bölünmüş durumda: bir yarısı kapıları izliyor, öteki yarısı ağı.<br>
KALE-BRAIN ikisini kendi donanımınızda, tek bir serviste okur. Bulut yok.**

<img src="docs/badges/zero-cloud.svg" alt="Bulut: sıfır"> <img src="docs/badges/rust-bun.svg" alt="Rust ve Bun ile yazıldı"> <img src="docs/badges/out-of-sample.svg" alt="Ayarda kullanılmamış tohumlarla 750 benzetimin 750'si"> <img src="docs/badges/known-cves.svg" alt="Bağımlılıklarda bilinen CVE: 30 Aralık 2026'da 0"> <img src="docs/badges/ledger.svg" alt="Defter: yerel, Ed25519"> <a href="LICENSE"><img src="docs/badges/license.svg" alt="Lisans: AGPL-3.0"></a>

[Deneyin](#deneyin) · [Karşılaştırma](#neyle-karşılaştırılır) · [Nasıl yapıldı](#nasıl-yapıldı) · [Neler sınanmadı](#henüz-sınanmayanlar) · [Kendi eviniz](#kendi-evinize-bağlayın) · [English](README.md)

<img src="docs/assets/demo-attack-tr.webp" width="960" alt="Benzetilmiş evde zorla giriş: Zigbee sensörleri zayıflar, bahçe kamerası Wi-Fi'dan düşürülür, kilit zorlanır. KALE üç adımı kat planında birbirine bağlar, açıklar ve tanınmayan iki cihazı ağdan ayırır.">

<sub>Benzetilmiş bir zorla giriş, gerçek hızın on katında. Öncesindeki sakin dakikalar daha da hızlı akıyor.</sub>

</div>

Sesi kesilen bir kapı sensörü, pili bitmiş gibi görünür. Wi-Fi'dan düşen kamera güncelleme alıyor olabilir. Zorlandığını bildiren kilide belki bir çocuk asılmıştır. Hepsinin masum bir açıklaması var ve her biri ayrı bir uygulamada görünüyor.

Üçü de üç dakika içinde olursa bu bir hırsızlıktır. Bunu fark eden bir şey istedim.

KALE-BRAIN ham ağ paketlerini, Zigbee2MQTT'yi, Home Assistant'ı, kameraları ve Wi-Fi/Bluetooth çerçevelerini dinler. Kanıtları toplar, ne olduğunu düşündüğünü ve nedenini söyler, süreli olarak tepki verebilir: tanınmayan cihazları ağdan ayırır, kapıları kilitler, sireni çalar.

**Durum:** 0.1.0, ilk herkese açık sürüm. Testlerin neredeyse tamamı benzetilmiş bir evde yapıldı, gerçek bir ağı izlemeye daha yeni başladı. Bu yüzden deneme kipinde (dry-run) açılır: ne yapacağını söyler, hiçbir şeyi değiştirmez.

## Deneyin

```bash
docker run --rm -p 127.0.0.1:5253:5253 -e KALE_DEMO=true -e KALE_LISTEN=0.0.0.0:5253 ghcr.io/microbiorna/kale-brain
```

<http://127.0.0.1:5253> adresini açın ve *RF Boğma ve Zorla Giriş* satırındaki **Başlat**'a basın. Hesap yok, demo ağınıza dokunmaz.

Gördüğünüz, otuzdan fazla cihazı olan benzetilmiş bir ev. Ethernet çerçevesi, Zigbee mesajı, 802.11 çerçevesi ve kamera karesi üretir; dedektörler yalnızca bunları alır. Hiçbir alarm önceden yazılmadı.

Tıklamaya değer yerler:

1. Plandaki 1, 2, 3 numaraları saldırının adımlarıdır. Aynı adımlar sağda açıklanır.
2. **Olayı incele**, her kanıtın ne kadar ağırlık taşıdığını gösterir.
3. **Defter**, ardından *Bu tarayıcıda doğrula*, ardından *Bir harfi değiştir*.
4. Her cihaz tek tıkla karantinaya alınır, bir tıkla geri gelir.

Kaynak koddan: `./scripts/dev-up.sh`. İlk derleme birkaç dakika, sonraki açılışlar beş saniye kadar sürer.

![Zorla giriş anında kat planı, üç adım ve kanıtları](docs/assets/hero-attack-chain-tr.png)

## Neyle karşılaştırılır?

Video kaydedicinin ya da güvenlik duvarının yerine geçmez. İkisinin arasında kalan yere bakar.

| | [Frigate](https://frigate.video) | [Firewalla](https://firewalla.com) | Bulut kameralar | **KALE-BRAIN** |
|---|---|---|---|---|
| Nedir? | Nesne tespitli yerel video kaydedici | Güvenlik duvarı cihazı | Kamera ve üreticisinin hizmeti | Ağ, radyo, sensör ve kamerayı birlikte değerlendirir |
| Kamera görüntüsünü anlar | Evet, asıl gücü | Hayır | Evet | Temel düzeyde: insan, zorlanan kapı. Kayıt tutmaz |
| Kapı, hareket, kilit sensörleri | Home Assistant üzerinden | Hayır | Üreticinin kendi ürünleri | Zigbee2MQTT, Home Assistant |
| Sinyal boğma, Wi-Fi bağlantı düşürme | – | – | – | Evet |
| Ağ trafiğini izler | Hayır | Evet, asıl gücü | Hayır | Evet, trafiğin geçtiği yerdeyse |
| Ele geçirilen cihazı keser | Hayır | Engeller, yeni cihazları karantinaya alır[^fw] | Hayır | Süreli olarak, aynı Linux köprüsündeki komşular arasında da |
| Hepsinden tek hüküm | Hayır | Hayır | Hayır | Evet, her kanıtın ağırlığıyla |
| Veri evde kalır | Varsayılan olarak[^fr] | Büyük ölçüde. Cihaz bilgileri ve özetlenmiş sorgular bulutuna gider[^fp] | Varsayılan olarak kalmaz | Evet, diğer bağlantıları kod reddeder |
| Kurcalanınca belli olan geçmiş | – | – | – | İmzalı, çevrimdışı doğrulanabilir |
| Gerçek evlerde kanıtlandı | Yıllardır | Evet | Evet | **Henüz değil** |

<sub>Çizgi: Aralık 2026'da belgelerinde bununla ilgili bir şey bulamadım. Yanlış bir şey yazdıysam lütfen bildirin.</sub>

[^fw]: [New Device Quarantine](https://help.firewalla.com/hc/en-us/articles/360058853313-Firewalla-New-Device-Quarantine). Bir cihazı aynı ağdaki diğerlerinden ayırmak için kendi erişim noktası gerekir.
[^fr]: Frigate+ ve üretken açıklamalar için bulut sağlayıcıları isteğe bağlıdır ve görüntüyü dışarı gönderir. [Frigate belgeleri](https://docs.frigate.video/).
[^fp]: [Questions related to privacy and data visibility](https://help.firewalla.com/hc/en-us/articles/360012760073-Questions-related-to-privacy-and-data-visibility).

## Nasıl yapıldı?

**Karantina ikinci katmanda da çalışmak zorunda.** İlk sürümde ele geçirilen prizin MAC adresini bir nftables kümesine koyup `inet` tablosunda düşürüyordum. Testler yeşildi, çünkü iki ayrı alt ağ kullanıyorlardı. İki cihazı aynı köprüye koyunca priz NAS ile hiçbir şey olmamış gibi konuştu: köprüden geçen çerçeveler `inet` tablosuna hiç uğramıyor. Artık `bridge` ailesinde ikinci bir tablo var. Süreyi çekirdekteki kümeler tutuyor, yani KALE çökse bile engel vaktinde kalkıyor. [Testi](crates/kale-net/tests/linux_kernel.rs), gerçek çekirdekte ağ ad alanlarından küçük bir ev kurup gerçek paketlerle geçmeye çalışıyor.

**Ayarda hiç kullanmadığım tohumlarla 750 koşu.** 450'sinde doğaçlama yapan bir saldırgan var; sinyallerin %3'ü kayboluyor, %3'ü iki kez geliyor, saatler 400 ms'ye kadar kayıyor. Kalan 300'ü sıradan gün ve yarısında yanlış alarma yol açabilecek her şey aynı anda oluyor. 450 saldırının hepsi yakalanıp durduruldu, sıradan günlerin hiçbirinde alarm çalmadı. Bir engel, ancak baytlar gerçekten kesilirse sayılıyor. Bu bana mantığın tuttuğunu söylüyor. Gerçek bir ev hakkında kimseye bir şey söylemiyor. ([kod](crates/kale-sim/tests/scenarios.rs))

**Benzetimin gösteremediğini ilk gerçek ağ gösterdi.** Dakikalar içinde üç şey yanlıştı. Yapılandırmaya yeni eklediğim bilgisayar iki kez göründü ve eski kayıt yenisinin korumasını gölgeledi. Sunucu durmadan adres değiştirdi, çünkü konteynerlerinin aynı ağ kartının arkasında kendi adresleri var. Bulut sunucularının adları da zararlı yazılım sanıldı. Bunları düzeltirken daha kötüsünü buldum: ilk paketinde kendini router diye tanıtan bir saldırgan, envanterde gerçekten router *oluyordu*, router ise asla engellenmez. Artık bir adres onu kullanmakta olana ait ve ödünç alınan adres kayda geçmiyor. ([testler](crates/kale-net/tests/detection.rs))

**Yangında kapı kilitlenmemeli.** Bulduğum en kötü hata bu kuraldaydı. Kural, ilk duman bildiriminden 15 dakika sonra sönüyordu; oysa dedektör dumanı bir kez bildirir, yangın ise bir saat sürebilir. Artık herhangi bir duman, gaz veya karbonmonoksit dedektörü çaldığı sürece ve sonraki 15 dakikada kapı kilitlenmiyor, başka ne olursa olsun. [Testi](crates/kale-sim/tests/operator.rs) 50 dakika boyunca yakıyor ve KALE'yi ortasında yeniden başlatıyor.

**Kendi küçük MQTT istemcim.** Başta kullandığım kütüphane, TLS tarafında bilinen beş açık getiriyordu ve adları, KALE'yi yerel ağda tutan korumanın arkasından ikinci kez çözüyordu. KALE'ye MQTT 3.1.1'in küçük bir bölümü yetiyor; ben de [yalnızca o bölümü](crates/kale-physical/src/mqtt.rs) yaptım. 500 satırdan kısa ve testlerde gerçek bir Mosquitto ile konuşuyor. Kötü yanı: onu çok daha az kişi okudu.

**Defteri tarayıcı kendisi doğrulayabiliyor.** Her olay ve karar BLAKE3 ile zincirleniyor, Ed25519 ile imzalanıyor. Panel ham kayıtları indirip [bütün hesabı yeniden yapabiliyor](apps/dashboard/src/lib/ledger.ts), yani sunucunun cevabına bağlı kalmıyorsunuz. Sayfa elbette yine KALE'den geliyor. KALE'nin kendisinden şüpheleniyorsanız delil paketini dışa aktarıp başka bir bilgisayarda `kaled verify-bundle` ile doğrulayın.

![Tarayıcı kayıtları kendisi doğruladı ve değiştirilen tek harfi buldu](docs/assets/browser-ledger-verify-tr.png)

**Kanıt desibelle sayılıyor.** Zorla giriş -40 dB'den başlar; olağan bir günde ne kadar olası olmadığı budur. Her kanıt bir şey ekler, masum bir durum eksiltir, alarm +10'da çalar. Turing ve Good, Bletchley Park'ta böyle sayıyordu. İyi yanı şu: "neden çaldı?" sorusunun cevabı toplamın kendisi.

![Eksi 40 desibelden artı 42 desibele çıkan kanıt merdiveni](docs/assets/evidence-staircase-tr.png)

**Dışarıya bağlantı yok.** Dışa giden bütün bağlantılar, yalnızca özel adresleri kabul eden ve bir adın gerçekte neye çözüldüğüne de bakan [tek bir korumadan](crates/kale-egress/src/lib.rs) geçiyor. Panel başka sunuculardan hiçbir şey yüklemiyor.

## Neyi izler?

| | |
|---|---|
| **Ağ** | ARP zehirlemesi, port taraması, veri sızdırma, komuta sunucusu trafiği, sahte DHCP, TLS parmak izi (JA4), QUIC. Her cihaz için neyin olağan olduğunu öğrenir |
| **Sensörler ve kameralar** | Zigbee2MQTT, Home Assistant, RTSP ve ONVIF kameralar, kırılan cam gibi sesler |
| **Radyo** | Zigbee boğma, Wi-Fi bağlantı düşürme, sahte erişim noktası, BLE takip cihazları |
| **Ne yapabilir** | İnterneti keser, karantinaya alır, DNS ile engeller, kapıyı kilitler, sireni çalar, şifreli klip saklar. Her engel kendiliğinden biter, tek tıkla geri alınır ve kendi bilgisayarlarınıza dokunmaz |
| **Mahremiyet** | Evde biri varken iç kameralar kapalıdır, dışarıda insanlar maskelenir |

![Bilinmeyen bir sunucuya görüntü gönderen kameranın interneti kesildi](docs/assets/exfiltration-blocked-tr.png)

<sub>Bir kamera, daha önce hiç konuşmadığı bir sunucuya görüntü göndermeye başlıyor. Yirmi saniye sonra bağlantısı kesiliyor, evin geri kalanı çevrimiçi kalıyor.</sub>

```mermaid
flowchart LR
  net[Ağ paketleri] --> sentinel[kale-net]
  z2m[Zigbee2MQTT, HA] --> physical[kale-physical]
  rf[Wi-Fi, BLE] --> physical
  cam[Kamera, ses] --> physical
  sentinel --> core[kale-core<br/>korelasyon, davranış, defter]
  physical --> core
  twin[kale-sim<br/>benzetilmiş ev] -.ham sinyaller.-> sentinel
  twin -.ham sinyaller.-> physical
  core --> act[Karantina, kilit,<br/>siren, klip, bildirim]
  core --> panel[Panel]
```

Çekirdek Rust, panel Bun ile derlenen React. Çekirdek `crates/`, panel `apps/dashboard`, imajlar, şablonlar ve sürümler `infra/` ile `deploy/` içinde.

## Henüz sınanmayanlar

- **Gerçek bir hırsızlık ve gerçek bir evde uzun süreli kullanım.** Buradaki bütün tespit sayıları, bu proje için yaptığım bir benzetimden geliyor; testler benim varsayımlarımı paylaşıyor.
- **Ağırlıkları elle verdim.** Onları öğrenecek bir hırsızlık veri kümesi yok. Paneldeki olasılığı ölçülmüş bir sıklık değil, bir toplamın sonucu olarak okuyun.
- **Gerçek kameralar.** RTSP ve ONVIF, bu protokolleri konuşan bir sunucuyla sınandı. İnsan tespiti yapay sahnelerle eğitildi, sizin bahçenizde nasıl olacağını bilmiyorum. H.265 çözülmüyor.
- **Görmediği trafik.** Sızdırma ve tarama tespiti için KALE router'da, önündeki köprüde ya da ayna portunda olmalı. Donanım anahtarının iki portu arasındaki trafik hiç engellenemez.
- **Canlı kipte Linux dışında bir sistem.** Engelleme nftables veya iptables ister, ya da SSH ile ulaşılan bir router.
- **Monitör kipli adaptör olmadan Wi-Fi saldırıları.** Zigbee boğma için gerekmez; o, sinyal kalitesinden ve kaybolan düğümlerden anlaşılır.
- **Proje dışından bir inceleme.** Buna MQTT istemcisi ve defter biçimi de dahil.

Sertifikalı bir alarm sistemi değildir. [Güvenlik ve sınırlar](docs/tr/guvenlik.md) tehdit modelini, neyin nasıl sınandığını eksiksiz anlatır.

## Kendi evinize bağlayın

**Unraid:** sunucunun terminalinde bunu çalıştırın, sonra Docker sekmesinde Add Container altından *kale-brain* şablonunu seçin.

```bash
curl -fsSL https://raw.githubusercontent.com/microbiorna/unraid-templates/main/kale-brain.xml -o /boot/config/plugins/dockerMan/templates-user/my-kale-brain.xml
```

Doldurulacak bir alan yok. KALE ağınızı bulur, ilk yapılandırmasını yazar ve deneme kipinde başlar. Konteynerin güvenlik duvarını değiştirme izni bile yoktur.

**Docker, systemd, Home Assistant, MQTT, kameralar, radyo:** [Kurulum](docs/tr/kurulum.md). Panel, alarmlar, mahremiyet ve kendi kuralınızı yazmak için [Kullanım](docs/tr/kullanim.md).

Harekete geçmesine izin vermeden önce en az bir hafta izletin.

## Testleri çalıştırın

```bash
./scripts/verify-all.sh
```

Lint, birim ve özellik testleri, gerçek Linux çekirdeğinde nftables ve paket yakalama, gerçek Mosquitto, 750 koşu, Chromium'da panel, bağımlılıklarda bilinen açık taraması ve üretim imajının çekirdek güvenlik duvarında bir cihazı karantinaya alan bir test çalışır. Bu sayfadaki görseller çalışan programdan gelir (`./scripts/showcase.sh`).

## Hakkında

KALE-BRAIN'i ben tasarladım, içine ne gireceğine ben karar veriyorum. Geliştirirken yapay zekâ destekli kodlama araçlarından da yararlandım. Tasarım kararları [docs/DECISIONS.md](docs/DECISIONS.md) içinde.

[AGPL-3.0-or-later](LICENSE). Bir güvenlik sorunu mu buldunuz? [SECURITY.md](SECURITY.md). Yazı tipi: Commissioner (OFL-1.1).
