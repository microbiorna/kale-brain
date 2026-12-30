# Kullanım

[English](../en/usage.md)

## Nöbet

Açılış ekranı üç soruya cevap verir: ev ne durumda, KALE neyi izliyor, son saatte ne oldu.

- **Kat planı.** Kapı ve pencereler gerçek durumlarını gösterir. Kameraların önündeki koni gördükleri alandır; kalkan açıkken lensin önünde bir perde çizgisi durur, maskeli görüntüde koni taranır. Zigbee cihazlarının çevresindeki halka sinyal gücüdür. İplikler trafiktir: kalınlık hacmi, noktaların yönü verinin gittiği yönü gösterir. Üstteki ufuk çizgisinde konuşulan sunucuların adları durur.
- **İzlenen zincirler.** Tek başına şüpheli sinyaller burada birikir. Çubuk çizgiye ulaşmadıkça alarm yoktur. Çoğu hiç ulaşmaz; bu iyi bir şeydir.
- **Son olaylar.** Her çizgi deftere mühürlenmiş bir olaydır. Üzerine gelin ya da klavyeyle ok tuşlarını kullanın.

Bir cihaza tıklayınca canlı görüntüsü (kameraysa), trafiği, davranış DNA'sı ve düğmeleri açılır.

## Alarm geldiğinde

1. Başlık ne olduğunu, altındaki numaralar **nasıl** olduğunu söyler. Aynı numaralar planda saldırının geçtiği yerlerdedir.
2. "Ne yapıldı" listesi KALE'nin kendi başına attığı adımlardır. Engellerin yanında kalkacakları süre ve **Engeli kaldır** düğmesi vardır.
3. "Uygula" düğmesi varsa KALE bir adımı sizin onayınıza bırakmıştır.
4. **Olayı incele** kanıt merdivenini açar: başlangıçtaki olasılıktan hükme kadar her halkanın ağırlığı. 10 dB, hipotezi on kat olası kılar; 20 dB yüz kat.
5. Bitince **Çözüldü olarak kapat**. Gerçek bir tehdit değilse **Yanlış alarm**: zincir on dakika susar ve bir dahaki sefere daha güçlü kanıt ister (her seferinde 6 dB, en çok 18 dB).

**Delil paketini indir**, olayı bütün kanıtları ve imzalarıyla tek dosyada verir. Paket kendi başına doğrulanır; `kaled` programı dışında bir şeye, KALE'nin verilerine bile gerek yoktur:

```bash
kaled verify-bundle paket.json --key <açık anahtar>
```

## Elle müdahale

| Düğme | Ne yapar | Geri alma |
|---|---|---|
| İnternetini kes | Cihaz evdeki ağda kalır, dışarı çıkamaz | Tek tık ya da sürenin dolması |
| Karantinaya al | Cihaz hiçbir yere bağlanamaz | Tek tık ya da sürenin dolması |
| Acil kilit | Bütün akıllı cihazlar ve tanınmayanlar internetten kesilir, kapılara kilit komutu gider. Onayladığınız telefon ve bilgisayarlar ile router etkilenmez | "Acil kilidi kaldır" |

Acil kilit basılı tutularak çalışır. Klavyede iki kez Enter.

Yönetici (`admin`) cihazlar, KALE'nin kendisi ve ağ geçidi hiçbir yolla engellenemez. Duman veya gaz dedektörü çalarken kapılar kilitlenmez.

## Mahremiyet kalkanı

- **Otomatik**: evde biri varken iç kameralar kapanır, dış kameralarda insanlar maskelenir. Kimse yokken kameralar açılır.
- **Açık** ve **Kapalı** seçimleri buna uymaz, siz değiştirene kadar sürer.
- Kritik bir olayda (zorla giriş gibi) kalkan geçici olarak askıya alınır. Bu her seferinde deftere yazılır.

Kalkan görüntüyü gizlemez, **üretmez**: kapalı kameranın karesi KALE'den hiç çıkmaz.

## Ev modu ve bakım

KALE kimin evde olduğunu, sahibi yazılmış telefonlardan (`owner`) veya Home Assistant'taki `person.` varlıklarından öğrenir; "Evde" ve "Dışarıda" arasında buna göre kendiliğinden geçer. İkisi de yoksa seçtiğiniz mod geçerlidir ve "Dışarıda" seçilmedikçe evde birinin olduğu varsayılır: yanılırsa kameralar gereğinden fazla kapalı kalır, tersi olmaz. Cihaz kurarken veya ağı değiştirirken "Bakım ve elle müdahale" altından bakım modunu açın: izleme sürer, alarm eşiği çok yükselir.

## Cihazlar

KALE ilk gün sayım yapar: bulduğu her cihaz "tanınmayan" olarak listelenir, ama yeni olmak henüz aleyhine sayılmaz. İkinci günden sonra yeni gelen bir cihaz ipucudur.

Yeni bir cihaz ağa katıldığında "tanınmayan" olarak görünür. Sizinse **Güvenilir olarak onayla**, ardından **Düzenle** ile ad, tür ve oda verin. Tür önemlidir: "Akıllı priz" olarak işaretlenen bir cihazın port taraması yapması, bilgisayarın yapmasından çok daha şüphelidir.

**Davranış DNA'sı** cihazın olağan saatlerini, sunucularını ve yükleme hacmini gösterir. Büyük bir güncellemeden sonra cihaz değiştiyse **Baştan öğren**.

## Kasa

Kritik olaylarda kameraların alarmdan birkaç saniye önce başlayan kaydı burada durur. Klipler ChaCha20-Poly1305 ile şifrelidir ve yalnızca izlenirken, kare kare çözülür. Silinen klip geri getirilemez.

## Defter

Her olay, alarm, müdahale ve yönetici işlemi bir zincire mühürlenir. Üç bağımsız denetim vardır:

1. **Sunucuda doğrula**: KALE kendi zincirini kontrol eder.
2. **Bu tarayıcıda doğrula**: tarayıcınız ham kayıtları indirir ve bütün hesabı kendisi yapar, yani sunucunun cevabına bağlı kalmazsınız. Bu işi yapan sayfa yine KALE'den gelir. KALE'nin kendisinden şüpheleniyorsanız dışa aktardığınız delil paketini başka bir bilgisayarda doğrulayın.
3. **Tanık**: tarayıcınız son gördüğü kaydı hatırlar. Geçmiş geri alınırsa bir sonraki ziyarette söyler.

Komut satırından: `kaled verify --data <veri klasörü>`.

## Canlı senaryolar ve tatbikat

Demoda dört senaryo oynatılabilir. KALE neyin geleceğini bilmez; ikiz ham ağ paketi, Zigbee mesajı, radyo çerçevesi ve kamera karesi üretir. Gerçek kurulumda aynı yerde **Tatbikat** vardır: yüklü kurallarınızı ayrı bir ikizde sınar, eve dokunmaz.

## Kendi kuralınız

`config/rules.d/` klasöründe bir örnek bulunur. Kullanmak için `kale.toml` içinde:

```toml
[house]
rules_dir = "/etc/kale/rules.d"
```

Bir kural; başlangıç olasılığı, zincir halkaları, koşullar ve cevaplardan oluşur. Yerleşik bir kuralla aynı kimliği (`id`) kullanırsanız onu değiştirir. Değişiklikten sonra `kaled check-config` ve `kaled drill` çalıştırın.

## Komutlar

| Komut | Ne yapar |
|---|---|
| `kaled run [--demo]` | Servisi başlatır |
| `kaled check-config` | Yapılandırmayı ve kuralları denetler |
| `kaled drill` | Dört senaryoyu ayrı bir ikizde oynatır, sonucu yazar |
| `kaled replay kayit.pcap` | Bir ağ kaydında KALE'nin neyi fark edeceğini gösterir |
| `kaled verify` | Defterin tamamını doğrular |
| `kaled verify-bundle <dosya> --key <anahtar>` | Delil paketini doğrular |
| `kaled discover-cameras` | Ağdaki ONVIF kameraları arar |
| `kaled token [--rotate] [--sensor]` | Yönetici veya sensör anahtarını yazar, gerekirse yeniler |
| `kaled health` | Çalışan servisin sağlığını sorar |
