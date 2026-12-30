# KALE-BRAIN release archives

`./scripts/build-release.sh` puts its results into this folder. Git ignores them.

| File | Contents |
|---|---|
| `kale-brain-<version>-linux-<arch>.tar.gz` | The program, the dashboard, example configuration, systemd unit, Unraid template, documentation, licences. This text is its README |
| `kale-brain-<version>-image-linux-<arch>.tar.gz` | The Docker image, for `docker load`. No registry and no internet needed on the server |
| `SHA256SUMS` | Checksums of all of them |

Check the download first:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

## Try it

The program needs glibc 2.36 or newer: Debian 12, Ubuntu 24.04, Fedora 37. It starts on a digital twin and touches nothing on your network.

```bash
./kaled run --demo --data ./demo --dashboard ./dashboard
```

Then open <http://127.0.0.1:5253>.

## Install it with Docker

```bash
docker load --input kale-brain-<version>-image-linux-<arch>.tar.gz
```

Unpack the other archive next to it, write `config/kale.toml` as described in `docs/en/installation.md`, and start it from that folder:

```bash
KALE_IMAGE=kale-brain:<version> COMPOSE_PROFILES=live docker compose up -d --no-build
```

## Install it with systemd

```bash
sudo useradd --system --home-dir /var/lib/kale --shell /usr/sbin/nologin kale
sudo install -m 0755 kaled /usr/local/bin/kaled
sudo mkdir -p /etc/kale/secrets /usr/share/kale/dashboard /usr/share/doc/kale
sudo cp -r dashboard/. /usr/share/kale/dashboard/
sudo cp LICENSE THIRD-PARTY-NOTICES.txt /usr/share/doc/kale/
sudo cp config/kale.example.toml /etc/kale/kale.toml
sudo cp kaled.service /etc/systemd/system/
```

Edit `/etc/kale/kale.toml` and the `LoadCredential` lines of the unit, then:

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now kaled
```

---

# KALE-BRAIN sürüm arşivleri

`./scripts/build-release.sh` sonuçlarını bu klasöre koyar. Git onları yok sayar.

| Dosya | İçerik |
|---|---|
| `kale-brain-<sürüm>-linux-<mimari>.tar.gz` | Program, panel, örnek yapılandırma, systemd birimi, Unraid şablonu, belgeler, lisanslar. Bu metin onun README dosyasıdır |
| `kale-brain-<sürüm>-image-linux-<mimari>.tar.gz` | `docker load` için Docker imajı. Sunucuda ne kayıt deposu ne internet gerekir |
| `SHA256SUMS` | Hepsinin sağlama toplamları |

Denemek için arşivi açıp `./kaled run --demo --data ./demo --dashboard ./dashboard` komutunu çalıştırın ve <http://127.0.0.1:5253> adresini açın. glibc 2.36 veya daha yenisi gerekir (Debian 12, Ubuntu 24.04). Docker ve systemd ile kurulum komutları yukarıdakilerle aynıdır, ayrıntılar `docs/tr/kurulum.md` içindedir.
