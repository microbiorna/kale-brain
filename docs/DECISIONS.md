# Mimari Kararlar

Her kayıt: karar, gerekçe, vazgeçilen seçenek.

## D-001 — Katman birleştirme için ayrı `kale-engine` ve `kale-server` crate'leri
Dört çekirdek crate birbirini yalnızca `kale-core` üzerinden tanır. Hattı birleştiren kod `kale-engine` içindedir; böylece canlı servis, simülatör testleri ve tatbikat modu **aynı** tespit hattını çalıştırır. Vazgeçilen: birleştirmeyi sunucuya gömmek (simülatör farklı bir kod yolunu test ederdi).

## D-002 — Simülatör ham sinyal üretir, alarm üretmez
İkiz; Ethernet çerçevesi, Zigbee2MQTT JSON'u, 802.11 ve BLE baytları, kamera karesi üretir. Alarm yalnızca gerçek dedektörler onu bulursa oluşur. Vazgeçilen: hazır `PortScan` olayı yayınlamak (hiçbir şeyi kanıtlamaz).

## D-003 — Kanıt ağırlıkları desiban (dB) cinsinden toplanır
Her kural bir ön olasılık, her kanıt bir log-odds ağırlığı taşır; aklayıcı kanıt negatiftir. "Neden alarm verdi?" sorusunun cevabı toplamın kendisidir. Vazgeçilen: elle ayarlanmış puan toplamı (yorumlanamaz) ve kara kutu model (denetlenemez).

## D-004 — Karantina zaman aşımı çekirdekte yaşar
nftables küme elemanları `timeout`, iptables kuralları `-m time --datestop` ile yazılır. KALE çökse bile kural kendiliğinden düşer. Yönetici katmanı ayrıca TTL'i izler ve geri alır.

## D-005 — Zaman olay zamanıdır
Bütün motorlar `Timestamp` alır, saat okumaz. İkiz 24 saati saniyeler içinde oynatabilir ve testler deterministiktir.

## D-006 — Docker imajlarında bun, bookworm üzerine kopyalanır
`oven/bun` imajı Debian 13 (trixie) tabanlı. Bookworm kuralı için yalnızca `bun` ikilisi `debian:bookworm-slim` üzerine alınır.

## D-007 — Karantina sürücüsü yalnızca uygular, politika yöneticidedir
Kimin, ne kadar süreyle ve kaç cihazın engelleneceğine `QuarantineManager` karar verir. Sürücüler (nftables, iptables, AdGuard Home, Unbound, dry-run) yalnızca uygular ve geri alır. Böylece her sürücü aynı güvenlik güvencelerinin arkasındadır.

## D-008 — ARP zehirlemesi yerine router kuralı
Karantina, cihazı ARP ile izole etmez; bu bir saldırı tekniğidir ve ağı kararsızlaştırır. KALE ağ geçidinde çalışmıyorsa `command_prefix` ile router üzerindeki `nft` SSH üzerinden kullanılır, o da yoksa DNS düzeyinde engelleme yapılır.

## D-009 — Öğrenme aşamasındaki profil hüküm vermez
DNA profili olgunlaşmadan "bilinmeyen hedef" iddiası üretilmez. Kara liste, DGA, ARP ve tarama tespiti öğrenmeden bağımsız, ilk andan itibaren çalışır.

## D-010 — Gerçek çekirdek testleri konteynerde
Sahte güvenlik duvarına karşı geçen test çekirdek davranışını kanıtlamaz. `scripts/linux-integration.sh`, tek kullanımlık ayrıcalıklı bir konteynerde ağ ad alanlarıyla küçük bir ev kurar ve gerçek paketlerle dener.

## D-011 — Sahte servisler ayrı bir geliştirme crate'inde
MQTT broker'ı, Home Assistant sunucusu ve H.264 yayınlayan RTSP kamerası `kale-testkit` içindedir. Gerçek protokolü gerçek soket üzerinden konuşurlar, yalnızca testlerde kullanılırlar. Gerçek Mosquitto ayrıca konteynerde denenir.

## D-012 — KC-001 ağırlıkları şanssız gün deneyinden sonra düzeltildi
14 şanssız günün 2'sinde yanlış alarm görüldü. Çözüm eşiği yükseltmek olmadı: kendi yeniden başlattığını bildiren kamera kör sayılmaz, iki düğümlük parazit zayıf kanıttır (10 dB, her ek düğüm +5), gündüz evde biri varken -8 dB, ev boşken +18 dB. Doğrulama, ayarda kullanılmayan tohumlarla yapıldı.

## D-013 — Müdahale kaydı, müdahalenin kendisi kadar önemlidir
Reddedilen, atlanan ve başarısız olan eylemler de nedeniyle birlikte deftere mühürlenir (`Denied`, `Skipped`, `Failed`).

## D-014 — Panel: React + yalnızca Bun, hazır bileşen kütüphanesi yok
Derleyici, paket yöneticisi ve test koşucusu tek araç: `bun`. Plan, zaman çizelgesi ve kanıt merdiveni bu ürüne özgü olduğu için elle çizildi; genel bir grafik kütüphanesi ne gerekli çizimi verir ne de küçük kalır. Vazgeçilen: Vite, Tailwind, hazır grafik kütüphaneleri.

## D-015 — Renkler gözle değil hesapla seçildi
RF, fiziksel ve siber alan renkleri ile alarm rengi, protan ve deutan görme benzetimi altında ayırt edilebilirlik ve zemin kontrastı için aranıp doğrulandı (`#9964e5`, `#679725`, `#3da7e4`, `#f46b65`). İlk seçilen mavi-mor ikilisi bu sınavdan kaldı. Renk hiçbir yerde tek başına anlam taşımaz: yanında her zaman şekil ve sözcük vardır.

## D-016 — Saldırı, olaylarla değil zincirin halkalarıyla anlatılır
Bir zorla girişte on altı kanıt vardır ama hikâye üç adımdır: sinyal bastırıldı, kamera körleşti, kapı zorlandı. Plandaki numaralar, "neden" listesi ve kanıt merdiveni aynı halkaları kullanır; tek tek kanıtlar her halkanın altında açılır.

## D-017 — Fontlar dosya olarak sunulur
Bun fontları CSS'e `data:` adresi olarak gömer, sunucunun güvenlik politikası (`font-src 'self'`) bunu engeller. Politikayı gevşetmek yerine derleme betiği fontları ayrı dosya olarak kopyalar.

## D-018 — Panelden yapılan düzenleme yapılandırma dosyasını yener
Yönetici bir cihazın adını, türünü, odasını veya yerini değiştirdiğinde bu bir yama olarak saklanır ve açılışta dosyadaki değerin üstüne uygulanır. Vazgeçilen: yapılandırma dosyasını programın yazması (yorumları ve düzeni bozar).

## D-019 — Canlı konteyner kök kullanıcıyla ama yetkisiz çalışır
`nft` ve `iptables` ayrı süreçlerdir ve yetkiyi yalnızca kök kullanıcıdan ya da dosya yetkilerinden alabilir; dosya yetkileri `no-new-privileges` ile çalışmaz. Bu yüzden canlı kip kökle açılır, bütün yetkiler düşürülür ve yalnızca `NET_ADMIN`, `NET_RAW` ile kendi birimlerine erişim için `DAC_OVERRIDE` ve `FOWNER` verilir; dosya sistemi salt okunurdur. Demo hiçbir yetki almaz ve kök olmayan kullanıcıyla çalışır.

## D-020 — Sağlık denetimi tespit döngüsüne sorar
`/api/health` ana döngüye bir soru gönderir ve cevabı bekler. Web sunucusu ayakta ama tespit durmuşsa cevap `503 stalled` olur. İmajda curl bulunmadığı için aynı soruyu `kaled health` sorar.

## D-021 — Uçtan uca testler taklit sunucu kullanmaz
Playwright her test dosyası için gerçek `kaled` ikilisini kendi veri klasörüyle başlatır. Tarayıcıdaki her hata, uyarı, başarısız istek ve evin dışına giden her adres testi düşürür. Playwright da Bun üzerinde koşar.

## D-022 — `.env` depoda durur, sır içermez
`docker compose up -d` komutunun yapılandırmasız demoyu açması için varsayılan profil `.env` içindedir. Parolalar yalnızca git dışındaki `config/secrets/` klasöründe durur.

## D-023 — Karantina iki katmanda uygulanır: yönlendirme ve köprü
nftables'ın `inet` ailesi yalnızca yönlendirilen trafiği görür. Aynı ağdaki priz ile NAS birbirine köprüden ulaşır ve bu trafik oraya hiç uğramaz. Çekirdek testleri ayrı alt ağlar kullandığı için bu açık önce görünmedi; aynı köprüde kurulan ikinci bir test evi onu kanıtladı. Çözüm, `bridge` ailesinde ikinci bir tablodur. Çekirdeği bunu desteklemeyen küçük router'larda sürücü yönlendirilen trafikle sınırlı çalışır ve bunu günlüğe yazar.

## D-024 — MQTT istemcisi bize ait
`rumqttc` iki sorun taşıyordu: TLS özelliği, bilinen beş açığı olan eski bir `rustls-webpki` getiriyordu ve TLS'li bağlantıda adı ikinci kez kendisi çözdüğü için egemenlik koruması atlanabiliyordu. KALE'nin ihtiyacı olan MQTT 3.1.1 altkümesi küçüktür; her bağlantı ve her yeniden bağlanma artık korumadan geçer. Gerçek Mosquitto ile sınanır.

## D-025 — Zaman kütüphanesi `jiff`
`chrono` ve `chrono-tz` artık bakılmıyor. `jiff` saat dilimi verisini yanında taşır, yaz saati geçişlerinde var olmayan ve iki kez yaşanan saatleri açıkça ele alır.

## D-026 — İçerik politikası gevşetilmez
Panel `style-src 'self'` ve `img-src 'self' blob:` ile çalışır; satır içi biçem ve `data:` adresleri kapalıdır. Uçtan uca testler her politika ihlalini hata sayar.

## D-027 — Varlık bilinmiyorsa evde biri var sayılır
Telefonu veya `person` varlığı tanımlanmamış bir evde "kimse görünmüyor" bilgisi "kimse yok" demek değildir. İlk sürüm bunu ayırt etmiyordu: otomatik kalkan hiç devreye girmiyor ve "evde kimse yok" ağırlığı her zincire ekleniyordu. Artık ilk gerçek geliş veya gidiş görülene kadar ev modu esas alınır. Olası hata kameraları gereksiz karartmaktır; insanları habersiz çekmek değil.

## D-028 — Sürüm numarası 0.1.0-rc1
Kod 1.0.0 diyordu, ama KALE henüz gerçek bir evi korumadı. İlk etiket `v0.1.0-rc1` ve `Cargo.toml`, panel, imaj, arşiv adları aynı numarayı taşır; `build-release.sh` etiketle uyuşmayan numarayı reddeder.

## D-029 — İmaj çapraz derlenir
Rust'ı QEMU altında derlemek dakikalar yerine saatler sürer. Derleyiciler her zaman derleyen makinenin mimarisinde çalışır, yalnızca son katmanın paket kurulumu emüle edilir. Vazgeçilen: mimari başına ayrı Dockerfile.

## D-030 — GitHub iş akışları Forgejo'da çalışmaz
Forgejo, `.forgejo/workflows` yoksa `.github/workflows` içindekileri çalıştırır. Private depoda kazara iş başlamasın diye o klasör vardır ve boştur; ayrıca her iş `github.server_url` değerini denetler. Eylemler etiketle değil commit özetiyle sabitlenir.

## D-031 — Rozetler ve görseller depodadır
Rozet servisleri README'yi açan herkesi dış bir sunucuya gönderir. Sıfır bulut diyen bir projenin rozetleri de yereldir. Değişen değerlerin (bilinen açık sayısı) yanında tarihi yazar.

## D-032 — Dedektörler ses olayı değildir
Home Assistant'taki duman sensörü "duman alarmı sesi" olarak kaydediliyor, Zigbee2MQTT'deki hiç tanınmıyordu ve kapı kuralı başlangıçtan 15 dakika sonra sönüyordu. Artık ayrı bir `Hazard` olayı ve `smoke_detector` türü var. `heat` sınıfı bilerek alınmadı: kalorifer sensörleri de onu kullanır ve kapıları sonsuza dek kilitlenemez yapardı.

## D-033 — Bir IP adresi onu kullananındır
Kayıt defteri her donanım adresine tek IP yazıyor, ilk karede ne iddia edildiyse ona inanıyordu. Gerçek ağda bunun dört sonucu çıktı: kendi adresi olan konteynerler sunucunun adresini saniyede bir değiştirdi, dosyaya sonradan yazılan bilgisayar ikinci bir cihaz oldu, ilk paketinde "ben router'ım" diyen saldırgan engellenemeyen router'a dönüştü, ödünç alınmış bir adres engelin içine girebildi. Artık her adresin bir sahibi, arkasındaki donanım adresi ve son duyulma zamanı var. Sahibi on dakika susmadan adres başkasına geçmez; DHCP sunucusunun verdiği adres hemen geçer. Engel, korunan bir cihazın da kullandığı adresleri dışarıda bırakır.

Vazgeçilen: yalnızca IP ile yazılmış cihaza ilk duyulan MAC'i kalıcı olarak vermek. Aynı kartı paylaşan konteynerlerde sunucunun kendisini o cihaza dönüştürürdü.

## D-034 — Var olan bir ad üretilmiş sayılmaz
Bulut yük dengeleyicilerinin adları (`api-slb-….elb.amazonaws.com`) harf istatistiğine göre rastgeledir ve gerçek ağda beş dakikada bir yanlış alarm verdi. Zararlı yazılımın ürettiği adların ise neredeyse hiçbiri yoktur. Artık yalnızca cevapsız kalan ya da "böyle bir ad yok" cevabı alan adlar sayılır. "Bu türde kayıt yok" ve "şu sunucuya sor" cevapları da ad hakkında bir şey söyler; bunun için cevabın yetki bölümü okunur. İlk düzeltme bunu atlamıştı ve saatler içinde üç yanlış bulgu daha çıktı. Evdeki çözücünün (AdGuard Home, Unbound) dışarıya tekrarladığı soru da çözücüye değil, soruyu ilk sorana yazılır.

Vazgeçilen: bulut alan adları için bir istisna listesi. Eskir, üstelik dinamik DNS kullanan zararlı yazılımları da saklar.

## D-035 — İlk yapılandırmayı KALE yazar, güvenlik duvarı iznini istemez
Boş bir klasörle başlayan kurulum hata verip duruyordu. `KALE_INIT` ile KALE ağ kartını ve ağ geçidini bulur, geçidi ve kendi sunucusunu korumaya alır, geri kalan her şeyi kapalı ama hazır bırakır. Unraid şablonu `NET_ADMIN` istemez: `dry-run` için gerekmez ve yanlış bir ayar bile ağı kesemez. Var olan bir dosyaya asla dokunulmaz.

## D-036 — Güven konusunda son karar geçerlidir
Paneldeki güven seçimi her açılışta dosyadakinin üzerine yazılıyordu. Dosyada bir cihazı sonradan `admin` yapan kişi, koruma var sanıyordu. Artık durumla birlikte dosyanın o günkü değeri de saklanır: dosya değiştiyse dosya, değişmediyse paneldeki seçim geçerlidir. Korunan bir cihazın süren engeli de hemen kalkar.

## D-037 — Sürüm 0.1.0
D-028'deki ön sürümün yerini alır. İmaj `ghcr.io` üzerinde `0.1.0`, `v0.1.0`, `0.1` ve `latest` etiketlerini taşır; ön sürümler `latest` olmaz.

## D-038 — İlk gün sayımdır, haber değil
Yeni kurulan KALE evdeki her cihazı ilk kez görür. "Daha önce görülmemiş" kanıtı o gün hiçbir şey ayırt etmez, ama her cihaz için bir saldırı zinciri başlatıyordu; panel altı yedi "Ağa sızan yabancı cihaz" satırıyla açılıyordu. İlk 24 saatte bulunan cihazlar günlüğe yine yazılır, "tanınmayan" olarak listelenir, ama kanıt sayılmaz. Port taraması veya tuzağa dokunma gibi davranışlar o gün de tam ağırlığıyla sayılır.

Kabul edilen bedel: ilk gün gelen bir saldırgan, yeni olduğu için ek puan almaz.

## D-039 — Deneme kipi bütün ev için geçerlidir
0.1.0'da `dry-run` yalnızca ağ sürücüsüydü. Belge "hiçbir şeyi değiştirmez" diyordu, ama Home Assistant bağlıysa bir alarm kapıları gerçekten kilitliyor ve sireni çalıyordu; panel ve bildirim de yapılmamış engelleri "yapıldı" diye yazıyordu. Karar tek yerde, müdahaleyi yürüten katmanda verilir: sürücü `dry-run` ise dışarıya hiçbir komut çıkmaz, kayıt `rehearsed` durumunu alır ve olay açık kalır. AdGuard Home ve Unbound sürücüleri de kurulmaz. Denemeden kalan engel, sonradan gerçek sürücü seçilince uygulanmaz.

Ağa dokunmadan kilit ve siren isteyen için `driver = "none"` vardır. Vazgeçilen: kilit ve siren için ayrı bir deneme anahtarı. "Hiçbir şeyi değiştirmez" sözü istisnasız olmalı.
