# UMKM Dynamic QR & Link Manager

QR code dinamis untuk UMKM: QR yang sudah dicetak mengarah ke `/r/<kode>`, jadi tujuan link bisa diganti kapan saja tanpa cetak ulang. Satu binary Go + SQLite, tanpa dependency frontend.

Dibuat untuk kasus QR review Google Maps, order WhatsApp, katalog digital, dan bio link multi-tombol.

## Fitur

- **Kategori link**: Google Maps, WhatsApp (auto `wa.me` + pesan, nomor `08` → `62`), Katalog, Bio (halaman multi-tombol), General URL.
- **Booking QR kosong**: cetak QR dulu, isi belakangan. Halaman menampilkan "belum aktif" (200, bukan 404) sampai diisi lewat Edit; kode bisa diketik atau dibuat otomatis (`qr-xxxxx`).
- **Halaman bio**: nama toko sebagai judul (fallback ke short code), kartu modern, foto profil (di-resize otomatis), inisial sebagai fallback, dark mode, preview langsung dari dashboard tanpa ikut menghitung scan.
- **QR custom**: bentuk modul (dots/rounded/pill/square), mata sudut, gradasi 2 warna, logo tengah + bingkai, caption cetak, preset tema. Export PNG 512/1024 dan SVG. Tombol **Pakai di Halaman Publik** menyimpan QR yang sedang tampil ke server, jadi QR di `/` selalu sama dengan dashboard.
- **Statistik**: scan harian 7/30 hari, total, breakdown perangkat (Android/iOS/Desktop/Other), filter per barcode.
- **Manajemen**: tabel link + pencarian, edit target tanpa ganti QR, reset statistik, hapus, export CSV.
- **Keamanan**: HTTP Basic Auth opsional + rate limit (8 percobaan gagal = blokir 5 menit).

## Menjalankan

```bash
cp .env.example .env    # isi AUTH_USER / AUTH_PASS
docker compose up -d --build
```

Dashboard: `http://localhost:8104/admin` — redirect publik: `/r/<kode>`, QR polos: `/qr/<kode>?size=1024`.

Halaman publik `/` adalah halaman promo di `static/public/index.html`, terpisah dari dashboard (`static/index.html`). Galeri menampilkan QR custom yang dipublikasikan dari dashboard sebagai kartu pertama, lalu mengisi kartu lain dari link aktif terbaru. Desain per link disimpan dari modal kustomisasi QR; link tanpa desain tersimpan memakai QR standar. Link booking yang belum diisi tidak ditampilkan.

Tanpa Docker:

```bash
CGO_ENABLED=1 go build -o maps-barcode .
./maps-barcode           # :8080, DB di ./data/database.db
```

`go-sqlite3` butuh CGO + gcc (di image builder sudah disiapkan).

## Konfigurasi

| Env | Default | Keterangan |
|---|---|---|
| `DB_PATH` | `./data/database.db` | Lokasi SQLite (WAL otomatis) |
| `PUBLIC_BASE_URL` | kosong | Alamat publik untuk isi QR & link, mis. `https://qr.umkmlocal.store`. Kosong = ikut host request |
| `AUTH_USER` | kosong | Kosong = dashboard terbuka tanpa login |
| `AUTH_PASS` | kosong | Pasang keduanya untuk mengaktifkan Basic Auth |

## API

Semua endpoint di bawah Basic Auth, kecuali endpoint QR publik dan `/api/public-examples`.

| Method | Path | Fungsi |
|---|---|---|
| GET | `/api/links` | Daftar link |
| GET | `/api/stats?range=7d\|30d&code=ALL` | Statistik scan |
| POST | `/api/create` | Buat link `{short_code, category, target_url, wa_phone, wa_text, store_name}` — `short_code` kosong = otomatis, `target_url` kosong = booking |
| POST | `/api/update` | Ganti target `{id, target_url, store_name}` — `store_name` opsional |
| POST | `/api/reset-stats` | Reset scan `{id}` |
| POST | `/api/delete` | Hapus link `{id}` |
| POST | `/api/avatar` | Foto profil bio `{id, image}` (JPEG data URL, kosong = hapus) |
| POST | `/api/publish-qr` | Simpan QR modal dashboard sebagai QR halaman publik `{image, short_code}` (PNG data URL) |
| POST | `/api/save-qr-design` | Simpan QR custom dan pengaturannya untuk satu link `{short_code, image, options}` |
| GET | `/api/qr-design-settings?code=<kode>` | Pengaturan desain link tersimpan (Basic Auth) |
| GET | `/api/qr-design?code=<kode>` | PNG QR custom tersimpan untuk link (publik) |
| GET | `/api/published-qr` | QR yang disimpan dari dashboard (PNG tersimpan, fallback QR demo) |
| GET | `/api/public-examples` | QR custom yang dipublikasikan dan link aktif terbaru untuk galeri publik (maksimal lima) |
| GET | `/api/config` | Alamat publik (`base_url`) untuk isi QR di dashboard |
| GET | `/api/export.csv` | Export CSV |
| GET | `/r/<kode>` | Redirect / halaman bio (publik) |
| GET | `/r/<kode>?preview=1` | Halaman bio tanpa mencatat scan (untuk preview) |
| GET | `/qr/<kode>` | PNG QR polos (publik) |
| GET | `/avatar/<kode>` | Foto profil halaman bio (publik) |

Skema SQLite dibuat dan dimigrasi otomatis saat start.

Short code yang diterima: `^[a-z0-9]+(-[a-z0-9]+)*$`, maksimal 64 karakter, tanpa kata terlarang (`r`, `qr`, `avatar`, `api`).

## Catatan

- `data/` dan `.env` tidak masuk git — backup sendiri file `database.db` (plus `-wal`/`-shm` saat app berhenti).
- Backup otomatis: `./backup.sh` (cron 03:15, simpan 14 hari di `~/Documents/maps-barcode-backup`, ikut ter-sync ke Google Drive oleh `rclone-sync`).
- QR bergaya digambar di browser (butuh CDN `qrcode-generator`); tombol "PNG Polos HD" tetap jalan tanpa internet.
- Logo QR disimpan di `localStorage` browser, tidak dibagikan antar perangkat.
- Hitungan scan naik sebelum redirect, jadi preview bot (WhatsApp/Telegram) ikut terhitung.
