# API Catatan dengan Autentikasi dan Peran

API CRUD satu sumber daya (`catatan`) dengan daftar, masuk, keluar, kata sandi di-hash
(bcrypt), token JWT, dan dua peran (`admin`, `pengguna`) dengan satu endpoint khusus admin.

Teknologi: Node.js (>= 22.13), Express, SQLite bawaan Node (`node:sqlite`), `bcryptjs`,
`jsonwebtoken`, `helmet`, `express-rate-limit`, `dotenv`.

## Menjalankan (PowerShell)
```powershell
node -v                      # harus 22.13 atau lebih baru
npm install
Copy-Item .env.example .env  # lalu isi .env (lihat di bawah)
npm test                     # pengujian logika
npm run seed:admin           # membuat akun admin dari ADMIN_EMAIL/ADMIN_PASSWORD di .env
npm start                    # http://localhost:3000
```
Isi `.env`:
- `JWT_SECRET`: buat dengan `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`.
  Server menolak berjalan bila kosong atau kurang dari 32 karakter.
- `ADMIN_EMAIL` dan `ADMIN_PASSWORD`: hanya untuk `npm run seed:admin`. Hapus `ADMIN_PASSWORD` setelahnya.
- **Jangan commit `.env`** (sudah ada di `.gitignore`), dan jangan menempelkannya ke PDF atau tangkapan layar.

## Endpoint
| Metode | Alamat | Akses | Hasil sukses |
|---|---|---|---|
| POST | `/auth/register` | publik | 201 |
| POST | `/auth/login` | publik | 200 + `access_token` |
| POST | `/auth/logout` | login | 204 |
| GET, POST | `/catatan` | login | 200, 201 |
| GET, PUT, DELETE | `/catatan/:id` | login, pemilik | 200, 200, 204 |
| GET | `/admin/users` | **admin** | 200 |

Kirim token di header: `Authorization: Bearer <access_token>`.
Peran `admin` hanya bisa dibuat lewat `npm run seed:admin`, bukan lewat `/auth/register`.

## Kode status
| Kode | Dipakai saat |
|---|---|
| 400 | Input tidak valid, id bukan angka, body bukan JSON |
| 401 | Belum login: tanpa token, token rusak, kedaluwarsa, sudah logout, atau login salah |
| 403 | Sudah login tetapi tidak berhak: pengguna biasa ke `/admin/users`, atau catatan milik orang lain |
| 404 | Catatan atau rute tidak ada |
| 409 | Email sudah terdaftar |
| 413 | Body lebih dari 10 KB |
| 429 | Terlalu banyak percobaan daftar/masuk |

## Daftar periksa dosen dan letaknya di kode
| Butir | Di mana |
|---|---|
| Kata sandi di-hash | `src/security.js` (`bcrypt.hash`, biaya 12), dipakai di `src/handlers.js` |
| Rahasia di variabel lingkungan | `src/config.js` membaca `JWT_SECRET` dari `.env`; tidak ada nilai bawaan |
| Masa berlaku token | `src/security.js` (`expiresIn`, bawaan 1 jam, `JWT_EXPIRES_IN`) |
| Pesan galat tidak membocorkan | login: satu pesan untuk email salah dan password salah; semua penyebab 401 token satu pesan; galat server 500 tanpa detail (`src/app.js`) |
| 401 dan 403 tepat | `src/middleware.js` (`authenticate` = 401, `requireRole` = 403) dan `ambilMilikSendiri` di `src/handlers.js` |

## Pengujian
- `npm test`: 15 pengujian logika (daftar, masuk, token, logout, CRUD, kepemilikan, peran, konfigurasi).
  Pengujian ini memakai req/res tiruan serta pengganti hash dan token dari `crypto` bawaan,
  jadi **tidak menguji Express, bcryptjs, dan jsonwebtoken itu sendiri**.
- `requests.http`: 23 permintaan nyata untuk ekstensi REST Client di VS Code (atau salin ke
  Postman atau Thunder Client). Jalankan ini dan ambil tangkapan layar untuk bukti pengujian.

## Keterbatasan yang saya ketahui (bahan analisis kelemahan, verifikasi sendiri)
| # | Kelemahan | Dampak | Perbaikan |
|---|---|---|---|
| 1 | `/auth/register` membalas 409 untuk email yang sudah ada | Penyerang bisa mengecek email mana yang terdaftar | Balasan seragam + verifikasi email |
| 2 | Pembatas percobaan disimpan di memori dan per alamat IP | Hilang saat restart, bisa dilewati banyak IP, di belakang proxy IP-nya salah | Penyimpanan bersama (Redis), `trust proxy`, penguncian per akun |
| 3 | Satu access token berlaku 1 jam, tanpa refresh token | Token yang bocor berguna sampai kedaluwarsa atau logout | Token pendek (5-15 menit) + refresh token berputar |
| 4 | Kebijakan password hanya panjang minimal 8 | Password lemah seperti `12345678` lolos | Daftar password umum, ukuran minimum lebih panjang, pengecekan kebocoran |
| 5 | Catatan orang lain dibalas 403, bukan 404, dan id berurutan | Orang bisa menebak id mana yang ada | Id acak (UUID), atau balas 404 |
| 6 | Tidak ada HTTPS di aplikasi | Token dan password terbaca jika lewat HTTP | Pasang di belakang HTTPS (proxy atau layanan hosting) |
| 7 | Tidak ada log audit login dan aksi admin | Sulit melacak penyalahgunaan | Catat percobaan login dan aksi admin |
| 8 | Daftar tolak token memenuhi tabel hanya dibersihkan saat ada logout | Tabel bisa membesar pada beban tinggi | Pembersihan berkala |

## Struktur
```
src/config.js      pengaturan dari .env
src/db.js          SQLite + skema
src/security.js    bcrypt dan JWT (satu-satunya berkas yang memakai keduanya)
src/middleware.js  authenticate (401) dan requireRole (403)
src/handlers.js    isi endpoint: auth, catatan, admin
src/app.js         menyusun Express, helmet, pembatas, rute, penangan galat
src/server.js      menjalankan server
scripts/seed-admin.js
tests/             pengujian logika
requests.http      koleksi permintaan
```
