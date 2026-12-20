// Membuat (atau menaikkan menjadi) akun admin dari ADMIN_EMAIL dan ADMIN_PASSWORD di .env.
// Peran admin tidak bisa dibuat lewat /auth/register, hanya lewat skrip ini.
import dotenv from "dotenv";
import { loadConfig } from "../src/config.js";
import { openDb } from "../src/db.js";
import { createSecurity } from "../src/security.js";

dotenv.config({ quiet: true });

const email = (process.env.ADMIN_EMAIL ?? "").trim().toLowerCase();
const password = process.env.ADMIN_PASSWORD ?? "";

if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) || password.length < 8 || Buffer.byteLength(password) > 72) {
  console.error("Isi ADMIN_EMAIL (email valid) dan ADMIN_PASSWORD (8-72 byte) di .env terlebih dahulu.");
  process.exit(1);
}

const config = loadConfig();
const db = openDb(config.dbPath);
const security = createSecurity(config);

// Akun admin bisa diambil alih orang lain.
const lama = db.prepare("SELECT role FROM users WHERE email = ?").get(email);
if (lama && lama.role !== "admin") {
  console.error("Email sudah dipakai akun pengguna biasa. Periksa atau hapus akun itu, atau pakai email lain.");
  process.exit(1);
}

const hash = await security.hashPassword(password);
db.prepare(
  `INSERT INTO users (email, password_hash, role) VALUES (?, ?, 'admin')
   ON CONFLICT(email) DO UPDATE SET role = 'admin'`,
).run(email, hash);

console.log(`Akun admin siap: ${email}`);
console.log("Hapus ADMIN_PASSWORD dari .env sekarang.");
