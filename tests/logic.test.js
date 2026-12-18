import { test } from "node:test";
import assert from "node:assert/strict";
import { siapkan, buatToken } from "./helpers.js";
import { loadConfig } from "../src/config.js";

// ---------- Daftar ----------
test("daftar: berhasil (201), peran 'pengguna', tanpa hash/password di respons", async () => {
  const { kirim } = siapkan();
  const r = await kirim("register", { body: { email: "Budi@Example.com ", password: "KataSandiKuat123" } });
  assert.equal(r.status, 201);
  assert.deepEqual(Object.keys(r.body).sort(), ["email", "id", "role"]);
  assert.equal(r.body.email, "budi@example.com");
  assert.equal(r.body.role, "pengguna");
});

test("daftar: password disimpan sebagai hash, bukan teks asli", async () => {
  const { db, kirim } = siapkan();
  await kirim("register", { body: { email: "a@example.com", password: "KataSandiKuat123" } });
  const { password_hash } = db.prepare("SELECT password_hash FROM users").get();
  assert.notEqual(password_hash, "KataSandiKuat123");
  assert.ok(!password_hash.includes("KataSandiKuat123"));
});

test("daftar: isian role dari klien diabaikan (tidak bisa jadi admin sendiri)", async () => {
  const { kirim } = siapkan();
  const r = await kirim("register", { body: { email: "x@example.com", password: "KataSandiKuat123", role: "admin" } });
  assert.equal(r.body.role, "pengguna");
});

test("daftar: data tidak valid -> 400, email ganda -> 409", async () => {
  const { kirim } = siapkan();
  assert.equal((await kirim("register", { body: { email: "bukan-email", password: "KataSandiKuat123" } })).status, 400);
  assert.equal((await kirim("register", { body: { email: "a@example.com", password: "pendek" } })).status, 400);
  assert.equal((await kirim("register", { body: { email: "a@example.com", password: "a".repeat(73) } })).status, 400);
  assert.equal((await kirim("register", { body: undefined })).status, 400);
  assert.equal((await kirim("register", { body: { email: { $ne: 1 }, password: ["x"] } })).status, 400);
  assert.equal((await kirim("register", { body: { email: "a@example.com", password: "KataSandiKuat123" } })).status, 201);
  assert.equal((await kirim("register", { body: { email: "A@example.com", password: "KataSandiKuat123" } })).status, 409);
});

// ---------- Masuk ----------
test("masuk: benar -> 200 + token Bearer; salah password dan email tak terdaftar -> 401 dengan pesan SAMA", async () => {
  const { kirim } = siapkan();
  await kirim("register", { body: { email: "a@example.com", password: "KataSandiKuat123" } });

  const ok = await kirim("login", { body: { email: "a@example.com", password: "KataSandiKuat123" } });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.token_type, "Bearer");
  assert.ok(ok.body.access_token.split(".").length === 3);
  assert.ok(ok.body.expires_in > 0);

  const salahSandi = await kirim("login", { body: { email: "a@example.com", password: "SalahSalah123" } });
  const tidakAda = await kirim("login", { body: { email: "tidakada@example.com", password: "KataSandiKuat123" } });
  assert.equal(salahSandi.status, 401);
  assert.equal(tidakAda.status, 401);
  assert.deepEqual(salahSandi.body, tidakAda.body);
});

test("masuk: isian kosong atau bertipe salah -> 400", async () => {
  const { kirim } = siapkan();
  assert.equal((await kirim("login", { body: {} })).status, 400);
  assert.equal((await kirim("login", { body: { email: "a@example.com" } })).status, 400);
  assert.equal((await kirim("login", { body: { email: { $gt: "" }, password: { $gt: "" } } })).status, 400);
});

// ---------- Token: 401 ----------
test("token: tanpa header, token acak, kedaluwarsa, rahasia lain, alg none, pengguna terhapus -> 401", async () => {
  const { db, kirim, bearer, daftarDanMasuk } = siapkan();
  const { id, token } = await daftarDanMasuk("a@example.com");

  const tanpa = await kirim("daftar", {});
  assert.equal(tanpa.status, 401);
  assert.equal(tanpa.headers["www-authenticate"], "Bearer");

  assert.equal((await kirim("daftar", { headers: { authorization: "Basic abc" } })).status, 401);
  assert.equal((await kirim("daftar", { headers: bearer("bukan.token.valid") })).status, 401);
  assert.equal((await kirim("daftar", { headers: bearer(buatToken({ sub: id, detik: -10 })) })).status, 401);
  assert.equal((await kirim("daftar", { headers: bearer(buatToken({ sub: id, rahasia: "s".repeat(48) })) })).status, 401);
  assert.equal((await kirim("daftar", { headers: bearer(buatToken({ sub: id, alg: "none" })) })).status, 401);

  assert.equal((await kirim("daftar", { headers: bearer(token) })).status, 200);
  db.prepare("DELETE FROM users WHERE id = ?").run(id);
  assert.equal((await kirim("daftar", { headers: bearer(token) })).status, 401);
});

test("token: semua penyebab 401 memakai pesan yang sama (tidak membocorkan alasan)", async () => {
  const { kirim, bearer, daftarDanMasuk } = siapkan();
  const { id } = await daftarDanMasuk("a@example.com");
  const a = await kirim("daftar", { headers: bearer(buatToken({ sub: id, detik: -10 })) });
  const b = await kirim("daftar", { headers: bearer(buatToken({ sub: id, rahasia: "s".repeat(48) })) });
  assert.deepEqual(a.body, b.body);
});

// ---------- Keluar ----------
test("keluar: token tidak berlaku lagi setelah logout", async () => {
  const { kirim, bearer, daftarDanMasuk } = siapkan();
  const { token } = await daftarDanMasuk("a@example.com");
  assert.equal((await kirim("daftar", { headers: bearer(token) })).status, 200);
  assert.equal((await kirim("logout", { headers: bearer(token) })).status, 204);
  assert.equal((await kirim("daftar", { headers: bearer(token) })).status, 401);
  assert.equal((await kirim("logout", { headers: bearer(token) })).status, 401);
});

// ---------- CRUD catatan ----------
test("catatan: alur CRUD lengkap", async () => {
  const { kirim, bearer, daftarDanMasuk } = siapkan();
  const { token } = await daftarDanMasuk("a@example.com");
  const h = bearer(token);

  const buat = await kirim("buat", { headers: h, body: { judul: "  Belanja ", isi: "susu" } });
  assert.equal(buat.status, 201);
  assert.equal(buat.body.judul, "Belanja");
  assert.ok(!("user_id" in buat.body));
  const id = String(buat.body.id);

  assert.equal((await kirim("lihat", { headers: h, params: { id } })).body.isi, "susu");
  assert.equal((await kirim("daftar", { headers: h })).body.length, 1);

  const ganti = await kirim("ganti", { headers: h, params: { id }, body: { judul: "Belanja bulanan" } });
  assert.equal(ganti.status, 200);
  assert.equal(ganti.body.judul, "Belanja bulanan");
  assert.equal(ganti.body.isi, "");

  assert.equal((await kirim("hapus", { headers: h, params: { id } })).status, 204);
  assert.equal((await kirim("lihat", { headers: h, params: { id } })).status, 404);
});

test("catatan: input tidak valid -> 400 (judul kosong, isi bukan teks, id bukan angka)", async () => {
  const { kirim, bearer, daftarDanMasuk } = siapkan();
  const { token } = await daftarDanMasuk("a@example.com");
  const h = bearer(token);
  assert.equal((await kirim("buat", { headers: h, body: { judul: "   " } })).status, 400);
  assert.equal((await kirim("buat", { headers: h, body: { judul: "x", isi: 123 } })).status, 400);
  assert.equal((await kirim("buat", { headers: h, body: { judul: "x".repeat(101) } })).status, 400);
  assert.equal((await kirim("lihat", { headers: h, params: { id: "1 OR 1=1" } })).status, 400);
  assert.equal((await kirim("lihat", { headers: h, params: { id: "abc" } })).status, 400);
  assert.equal((await kirim("lihat", { headers: h, params: { id: "999" } })).status, 404);
});

test("catatan: pengguna lain -> 403 dan data tidak berubah; daftar hanya milik sendiri", async () => {
  const { db, kirim, bearer, daftarDanMasuk } = siapkan();
  const a = await daftarDanMasuk("a@example.com");
  const b = await daftarDanMasuk("b@example.com");
  const buat = await kirim("buat", { headers: bearer(a.token), body: { judul: "Rahasia A", isi: "isi A" } });
  const id = String(buat.body.id);
  const hb = bearer(b.token);

  assert.equal((await kirim("lihat", { headers: hb, params: { id } })).status, 403);
  assert.equal((await kirim("ganti", { headers: hb, params: { id }, body: { judul: "diretas" } })).status, 403);
  assert.equal((await kirim("hapus", { headers: hb, params: { id } })).status, 403);
  assert.equal(db.prepare("SELECT judul FROM catatan WHERE id = ?").get(Number(id)).judul, "Rahasia A");
  assert.equal((await kirim("daftar", { headers: hb })).body.length, 0);
});

// ---------- Peran ----------
test("admin: tanpa token 401, pengguna biasa 403, admin 200 tanpa password_hash", async () => {
  const { kirim, bearer, daftarDanMasuk, jadikanAdmin } = siapkan();
  const biasa = await daftarDanMasuk("biasa@example.com");
  const admin = await jadikanAdmin("admin@example.com");

  assert.equal((await kirim("adminUsers", {})).status, 401);
  assert.equal((await kirim("adminUsers", { headers: bearer(biasa.token) })).status, 403);

  const ok = await kirim("adminUsers", { headers: bearer(admin.token) });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.jumlah, 2);
  assert.ok(!JSON.stringify(ok.body).includes("password_hash"));
  assert.ok(!JSON.stringify(ok.body).includes("$tes$"));
});

test("peran dibaca dari basis data: admin yang diturunkan langsung kehilangan akses walau token lama", async () => {
  const { db, kirim, bearer, jadikanAdmin } = siapkan();
  const admin = await jadikanAdmin("admin@example.com");
  assert.equal((await kirim("adminUsers", { headers: bearer(admin.token) })).status, 200);
  db.prepare("UPDATE users SET role = 'pengguna' WHERE id = ?").run(admin.id);
  assert.equal((await kirim("adminUsers", { headers: bearer(admin.token) })).status, 403);
});

// ---------- Konfigurasi ----------
test("konfigurasi: menolak JWT_SECRET kosong atau pendek, memakai nilai bawaan yang aman", () => {
  assert.throws(() => loadConfig({}), /JWT_SECRET/);
  assert.throws(() => loadConfig({ JWT_SECRET: "pendek" }), /JWT_SECRET/);
  const config = loadConfig({ JWT_SECRET: "k".repeat(40) });
  assert.equal(config.jwtExpiresIn, "1h");
  assert.equal(config.bcryptRounds, 12);
  assert.throws(() => loadConfig({ JWT_SECRET: "k".repeat(40), BCRYPT_ROUNDS: "2" }), /BCRYPT_ROUNDS/);
});
