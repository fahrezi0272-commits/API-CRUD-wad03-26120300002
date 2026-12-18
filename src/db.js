// Basis data SQLite bawaan Node (node:sqlite, butuh Node 22.13 atau lebih baru).
// Semua query memakai parameter (?) sehingga aman dari SQL injection.
import { DatabaseSync } from "node:sqlite";

const skema = `
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  email         TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'pengguna' CHECK (role IN ('admin', 'pengguna')),
  created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS catatan (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  judul           TEXT NOT NULL,
  isi             TEXT NOT NULL DEFAULT '',
  dibuat_pada     TEXT NOT NULL DEFAULT (datetime('now')),
  diperbarui_pada TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Token yang sudah di-logout (daftar tolak). exp = waktu kedaluwarsa token (detik).
CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti TEXT PRIMARY KEY,
  exp INTEGER NOT NULL
);
`;

export function openDb(path) {
  const db = new DatabaseSync(path);
  db.exec("PRAGMA foreign_keys = ON;");
  if (path !== ":memory:") db.exec("PRAGMA journal_mode = WAL;");
  db.exec(skema);
  return db;
}
