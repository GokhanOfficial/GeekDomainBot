# GeekDomainBot

Ultra hafif Telegram bot: domain ve SSL sertifika bitiş tarihlerini takip eder, seçtiğiniz günlerde bildirim gönderir. Tüm arayüz inline butonlarla çalışır; yalnızca domain/subdomain adı yazılır.

- Rust 2024, async runtime yok (2 thread + watchdog)
- SQLite (WAL) outbox: restart'ta bildirim kaybolmaz
- Domain expiry: RDAP (`rdap.org`) → WHOIS fallback
- SSL expiry: `rustls` + `x509-parser`, sadece port 443
- Bildirim günleri: `1, 3, 7, 14, 30, 90` (varsayılan `7, 1`)
- Docker: non-root, read-only root, 64 MB mem limit, healthcheck

## Hızlı Başlangıç

```bash
cp .env.example .env
# .env içindeki BOT_TOKEN değerini BotFather'dan aldığınız token ile değiştirin
docker compose up -d --build
docker compose logs -f
```

BotFather:

1. `/newbot` ile bot oluşturun
2. Token'ı `.env` dosyasına yazın
3. Bota `/start` gönderin

## Kullanım

| Buton | İşlev |
|---|---|
| ➕ Domain Ekle | Domain veya subdomain yazın; ana domain otomatik eklenir |
| 📋 Domainlerim | Liste, detay, manuel kontrol |
| 🔔 Bildirim Günleri | Domain bazında 1/3/7/14/30/90 toggle |
| 🗑 SSL Hedefi Sil / Domaini Sil | Onaylı silme |
| ❓ Yardım | Kurallar, limitler, verilerimi sil |

Komutlar: `/start`, `/help`, `/cancel`, `/verilerimi_sil`, `/stats` (yalnızca `ADMIN_ID`).

## Konfigürasyon

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `BOT_TOKEN` | — | Zorunlu |
| `DATA_DIR` | `/data` | Veri dizini |
| `DB_PATH` | `$DATA_DIR/bot.db` | SQLite yolu |
| `RUST_LOG` | `info` | Log seviyesi |
| `ADMIN_ID` | boş | `/stats` için Telegram ID |
| `DOMAIN_LIMIT` | `10` | Kullanıcı başına domain |
| `TARGET_LIMIT` | `20` | Domain başına SSL hedefi |
| `POLL_TIMEOUT_SECS` | `25` | getUpdates long poll |
| `CHECK_INTERVAL_HOURS` | `24` | Başarılı kontrol sonrası bekleme |
| `FAIL_RETRY_HOURS` | `6` | Hata sonrası retry |
| `NOTIFY_TICK_SECS` | `60` | Worker turu |
| `UTC_OFFSET_HOURS` | `3` | Gösterim timezone'u |
| `HEALTH_MAX_AGE_SECS` | `300` | Watchdog/healthcheck eşiği |
| `TELEGRAM_API_BASE` | `https://api.telegram.org` | Test için API kökü |

## Yedekleme

```bash
docker compose exec bot /usr/local/bin/geekdomainbot backup /data/backup.db
docker cp geekdomainbot:/data/backup.db ./backup.db
```

Geri yükleme:

```bash
docker compose stop
docker cp ./backup.db geekdomainbot:/data/bot.db
docker compose start
```

Bind mount kullanacaksanız dizin sahipliğini ayarlayın:

```bash
mkdir -p data && sudo chown 10001:10001 data
```

## Güncelleme

```bash
docker compose up -d --build
docker image prune -f
```

## Geliştirme

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test -- --ignored        # canlı RDAP/WHOIS/SSL testleri
cargo build --release
```

Healthcheck, yedek ve tek seferlik kontrol komutları binary içinde:

```bash
DATA_DIR=/data geekdomainbot healthcheck
DATA_DIR=/data geekdomainbot backup /data/backup.db
geekdomainbot check example.com
geekdomainbot check api.example.com
```

## Sorun Giderme

- **`BOT_TOKEN ortam değişkeni zorunlu`**: `.env` dosyası yok veya Compose env dosyasını okumuyor.
- **`BOT_TOKEN geçersiz (401 Unauthorized)`**: Token yanlış. `.env` düzeltildikten sonra `docker compose up -d` ile container'ı yeniden oluşturun (env değişikliği restart ile uygulanmaz). Bot 5 dakikada bir yeniden dener.
- **409 Conflict**: Aynı token ile ikinci bir örnek çalışıyor; eski container'ı durdurun.
- **Healthcheck unhealthy**: `docker compose logs` ile heartbeat hatasına bakın; watchdog 5 dakikada bir süreci yeniden başlatır.
- **Domain expiry alınamıyor**: Bazı ccTLD'lerde WHOIS expiry gizlidir; detay ekranında "bilinmiyor" görünür, periyodik deneme sürer. `docker compose exec bot geekdomainbot check example.com` ile tek seferlik test edin.
- **SSL kontrol edilemiyor**: Host yalnızca özel IP'ye çözümleniyorsa SSRF koruması reddeder; port 443 dışı desteklenmez.
- **Volume izni**: Bind mount kullanıyorsanız `chown 10001:10001` uygulayın.
