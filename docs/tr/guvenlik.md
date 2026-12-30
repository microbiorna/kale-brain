# Güvenlik ve sınırlar

[English](../en/security.md)

## KALE kendini nasıl korur?

- **Dışarı bağlantı yok.** Dışa giden her bağlantı tek bir denetimden geçer ve yalnızca yerel ağ adreslerine izin verilir. Ad çözümlemesi sonucu da denetlenir: bir ad sonradan genel bir adrese dönerse bağlantı kurulmaz. İstisnalar `[egress] allow` listesine elle yazılır.
- **Panel.** Yönetici anahtarı ilk açılışta üretilir. Oturum on iki saat sürer, bir dakikada en çok sekiz yanlış deneme kabul edilir. Durum değiştiren istekler yalnızca panelin kendisinden gelebilir; internetteki bir sayfa, alan adını bu makineye yönlendirse bile paneli kullanamaz. Sayfa hiçbir dış kaynağa izin vermeyen bir içerik politikasıyla sunulur.
- **Sensör anahtarı ayrıdır.** Ele geçirilen bir ESP32 yalnızca veri gönderebilir, hiçbir şeyi okuyamaz ve hiçbir kapıyı açamaz.
- **Kasa.** Klipler ChaCha20-Poly1305 ile şifrelenir. Parola verirseniz anahtar diskte tutulmaz, Argon2id ile türetilir.
- **Defter.** Kayıtlar BLAKE3 ile zincirlenir ve Ed25519 ile imzalanır. Açılışta tüm geçmiş doğrulanır; bozuk bir defter silinmez, kanıt olarak kenara alınır.
- **Konteyner.** Dosya sistemi salt okunurdur. Demo kök yetkisi olmadan çalışır; canlı kip yalnızca ham soket ve güvenlik duvarı yetkisi alır.

## KALE sizi KALE'den nasıl korur?

Yanlış bir karar evi ağsız bırakmamalıdır:

- Yönetici cihazları, ağ geçidi ve KALE'nin kendisi engellenemez. En az bir yönetici cihazı yazılmadan güvenlik duvarına dokunulmaz.
- Bilgisayarınızın adresini ödünç alan bir saldırgan, engellenirken bilgisayarınızı da götüremez: korunan bir cihazın kullandığı hiçbir adres engele yazılmaz.
- Her otomatik engel en çok bir saat sürer. Süre çekirdekte de tutulur: KALE çökse, makine donsa bile engel kalkar.
- Aynı anda en çok beş, saatte en çok on iki otomatik engel uygulanır.
- Engelden sonra `health_targets` yanıt vermezse engel hemen geri alınır.
- Duman, gaz veya karbonmonoksit dedektörü çaldığı sürece, ne kadar uzun olursa olsun, ve sonraki 15 dakikada kapılar kilitlenmez. Zigbee2MQTT ve Home Assistant'taki dedektörler kendiliğinden tanınır, mikrofon da duman alarmının sesini tanır.

Bu sayılar `[enforcement.policy]` altında değiştirilebilir.

## Neye karşı korumaz?

- **KALE'nin çalıştığı makine ele geçirilirse** saldırgan defterin anahtarına da ulaşır ve baştan yeni bir geçmiş yazabilir. Bunu yalnızca dışarıda kalan izler gösterir: tarayıcınızdaki tanık ve daha önce indirdiğiniz delil paketleri.
- **Göremediği trafiği değerlendiremez.** Ayna portu veya router üzerinde değilse sızdırma ve tarama tespiti çalışmaz.
- **Şifreli içeriği okumaz.** Kararlarını hedefe, hacme, zamana ve parmak izine göre verir. Alışılmış bir sunucu üzerinden yavaş yavaş sızdırılan veri gözden kaçabilir.
- **Aynı anahtardaki iki cihazı ayırmak** için nftables sürücüsü ve trafiğin KALE'nin yönettiği köprüden geçmesi gerekir. Donanım anahtarının iki portu arasındaki trafik router'a hiç uğramaz ve engellenemez. `iptables` sürücüsü bunun için `br_netfilter` ister. Bu konuda en sağlam önlem, akıllı cihazları ayrı bir VLAN'a almaktır.
- **DNS engelleme** doğrudan IP adresine bağlanan cihazı durdurmaz.
- **Elektrik veya internet kesilirse** KALE dışarıya haber veremez. Kesintisiz güç kaynağı ve hücresel yedek KALE'nin işi değildir.
- Onaylı bir alarm sistemi değildir; sigorta veya kolluk gerekliliklerini karşılamaz.

## Neler denendi, neler denenmedi?

Dürüst olmak gerekirse:

| Denendi | Nasıl |
|---|---|
| Tespit ve müdahale | Ham sinyal üreten dijital ikizde, ayarda hiç kullanılmamış 750 gün ve saldırıyla; mesaj kaybı, tekrar ve saat kaymasıyla |
| nftables, iptables, paket yakalama, Unbound | Gerçek bir Linux çekirdeğinde, gerçek paketlerle |
| MQTT | Gerçek Mosquitto ile |
| Görüntü-dil modeli | Gerçek Ollama ile |
| Panel | Gerçek servise karşı Chromium'da |
| Gerçek bir ağı izlemek | 0.1.0'ın ilk saatleri, konteynerleri ve sanal makineleri olan bir ev sunucusunda, deneme kipinde |

| Denenmedi | Ne demek |
|---|---|
| Gerçek kameralar | RTSP ve ONVIF, gerçek protokolü konuşan bir test sunucusuyla denendi. Kendi kameranızda ilk günler izleyin. |
| Gerçek görüntülerde silüet modeli | Model yapay sahnelerle eğitildi. Ayrılmış yapay sahnelerde yüzde 98 doğru; gerçek bir bahçede ne kadar doğru olduğunu **bilmiyoruz**. |
| Gerçek Home Assistant ve Zigbee2MQTT kurulumları | Arayüzleri, aynı mesajları üreten test sunucularıyla denendi. |
| Gerçek ses kayıtları | Ses sınıflandırıcı yapay seslerle ayarlandı. |
| Gerçek saldırganlar | Dijital ikizdeki başarı, evinizdeki başarının garantisi değildir. |

Bu yüzden KALE `dry-run` ile başlar. Önce izleyin, sonra yetki verin.
