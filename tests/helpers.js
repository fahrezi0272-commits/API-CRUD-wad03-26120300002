// Alat bantu pengujian. Pengujian ini TIDAK memakai Express, bcryptjs, maupun jsonwebtoken:
//  - req/res dibuat tiruan (hanya bagian yang dipakai handler)
//  - hash dan token memakai pengganti kecil dari modul crypto bawaan Node
// Jadi yang diuji adalah logika (validasi, 401/403, kepemilikan, logout), bukan pustakanya.
import { scryptSync, randomBytes, timingSafeEqual, createHmac, randomUUID } from "node:crypto";
import { openDb } from "../src/db.js";
import { createAuth } from "../src/middleware.js";
import { createAuthHandlers, createCatatanHandlers, createAdminHandlers } from "../src/handlers.js";

export const RAHASIA = "r".repeat(48);
const b64 = (nilai) => Buffer.from(typeof nilai === "string" ? nilai : JSON.stringify(nilai)).toString("base64url");
const tanda = (data, rahasia) => createHmac("sha256", rahasia).update(data).digest("base64url");

export function buatToken({ sub, jti = randomUUID(), detik = 3600, rahasia = RAHASIA, alg = "HS256" }) {
  const sekarang = Math.floor(Date.now() / 1000);
  const kepala = b64({ alg, typ: "JWT" });
  const isi = b64({ sub: String(sub), jti, iat: sekarang, exp: sekarang + detik });
  return `${kepala}.${isi}.${alg === "none" ? "" : tanda(`${kepala}.${isi}`, rahasia)}`;
}

export function securityPengganti() {
  return {
    async hashPassword(plain) {
      const garam = randomBytes(8).toString("hex");
      return `$tes$${garam}$${scryptSync(plain, garam, 16).toString("hex")}`;
    },
    async verifyPassword(plain, hash) {
      if (!hash) {
        scryptSync(plain, "garam-palsu", 16);
        return false;
      }
      const [, , garam, hex] = hash.split("$");
      return timingSafeEqual(scryptSync(plain, garam, 16), Buffer.from(hex, "hex"));
    },
    signToken(userId) {
      return { token: buatToken({ sub: userId }), expiresIn: 3600 };
    },
    verifyToken(token) {
      const [kepala, isi, tandaTangan] = token.split(".");
      if (!kepala || !isi) throw new Error("rusak");
      if (JSON.parse(Buffer.from(kepala, "base64url")).alg !== "HS256") throw new Error("alg ditolak");
      if (tandaTangan !== tanda(`${kepala}.${isi}`, RAHASIA)) throw new Error("tanda tangan salah");
      const payload = JSON.parse(Buffer.from(isi, "base64url"));
      if (payload.exp < Math.floor(Date.now() / 1000)) throw new Error("kedaluwarsa");
      return payload;
    },
  };
}

// Menjalankan rantai middleware + handler seperti Express, dengan req/res tiruan.
export async function panggil(rantai, req = {}) {
  const hasil = { status: 200, body: undefined, headers: {} };
  const res = {
    status(kode) { hasil.status = kode; return this; },
    json(data) { hasil.body = data; return this; },
    end() { return this; },
    set(nama, nilai) { hasil.headers[nama.toLowerCase()] = nilai; return this; },
  };
  const request = { headers: {}, params: {}, body: undefined, ...req };
  for (const fungsi of rantai) {
    let lanjut = false;
    await fungsi(request, res, () => { lanjut = true; });
    if (!lanjut) break;
  }
  return hasil;
}

// Menyusun semuanya dengan urutan yang sama seperti src/app.js.
export function siapkan() {
  const db = openDb(":memory:");
  const security = securityPengganti();
  const { authenticate, requireRole } = createAuth({ db, security });
  const auth = createAuthHandlers({ db, security });
  const catatan = createCatatanHandlers({ db });
  const admin = createAdminHandlers({ db });

  const rute = {
    register: [auth.register],
    login: [auth.login],
    logout: [authenticate, auth.logout],
    daftar: [authenticate, catatan.index],
    buat: [authenticate, catatan.create],
    lihat: [authenticate, catatan.show],
    ganti: [authenticate, catatan.replace],
    hapus: [authenticate, catatan.destroy],
    adminUsers: [authenticate, requireRole("admin"), admin.listUsers],
  };

  const kirim = (nama, req) => panggil(rute[nama], req);
  const bearer = (token) => ({ authorization: `Bearer ${token}` });

  async function daftarDanMasuk(email, password = "KataSandiKuat123") {
    const reg = await kirim("register", { body: { email, password } });
    const masuk = await kirim("login", { body: { email, password } });
    return { id: reg.body.id, token: masuk.body.access_token };
  }

  async function jadikanAdmin(email, password = "AdminSandiKuat123") {
    const { id, token } = await daftarDanMasuk(email, password);
    db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(id);
    return { id, token };
  }

  return { db, kirim, bearer, daftarDanMasuk, jadikanAdmin };
}
