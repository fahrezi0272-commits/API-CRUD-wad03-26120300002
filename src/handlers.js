// Isi setiap endpoint. Berkas ini tidak bergantung pada Express, hanya pada
// req.body / req.params / req.headers / req.user dan res.status().json().
const POLA_EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// ---------- Autentikasi ----------
export function createAuthHandlers({ db, security }) {
  const sisipPengguna = db.prepare("INSERT INTO users (email, password_hash) VALUES (?, ?)");
  const cariEmail = db.prepare("SELECT id, email, role, password_hash FROM users WHERE email = ?");
  const tolakToken = db.prepare("INSERT OR IGNORE INTO revoked_tokens (jti, exp) VALUES (?, ?)");
  const bersihkan = db.prepare("DELETE FROM revoked_tokens WHERE exp < ?");

  // Peran selalu 'pengguna'. Isian "role" dari klien diabaikan.
  async function register(req, res) {
    const body = req.body ?? {};
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = body.password;

    const detail = [];
    if (!email || email.length > 254 || !POLA_EMAIL.test(email)) detail.push("email tidak valid");
    if (typeof password !== "string" || password.length < 8) {
      detail.push("password minimal 8 karakter");
    } else if (Buffer.byteLength(password, "utf8") > 72) {
      detail.push("password maksimal 72 byte (batas bcrypt)");
    }
    if (detail.length > 0) return res.status(400).json({ error: "Data tidak valid.", detail });

    const hash = await security.hashPassword(password);
    try {
      const info = sisipPengguna.run(email, hash);
      return res.status(201).json({ id: Number(info.lastInsertRowid), email, role: "pengguna" });
    } catch (error) {
      if (String(error?.message).includes("UNIQUE")) {
        return res.status(409).json({ error: "Email sudah terdaftar." });
      }
      throw error;
    }
  }

  // Pesan galat sama untuk "email tidak ada" dan "password salah" agar tidak membocorkan akun mana yang ada.
  async function login(req, res) {
    const body = req.body ?? {};
    if (typeof body.email !== "string" || typeof body.password !== "string" || !body.email || !body.password) {
      return res.status(400).json({ error: "email dan password wajib diisi." });
    }

    const pengguna = cariEmail.get(body.email.trim().toLowerCase());
    const cocok = await security.verifyPassword(body.password, pengguna?.password_hash);
    if (!pengguna || !cocok || Buffer.byteLength(body.password, "utf8") > 72) {
      return res.status(401).json({ error: "Email atau password salah." });
    } //password yang salah bisa diterima.

    const { token, expiresIn } = security.signToken(pengguna.id);
    return res.status(200).json({
      token_type: "Bearer",
      access_token: token,
      expires_in: expiresIn,
      user: { id: pengguna.id, email: pengguna.email, role: pengguna.role },
    });
  }

  // Logout: token dimasukkan ke daftar tolak sampai kedaluwarsa.
  function logout(req, res) {
    tolakToken.run(req.token.jti, req.token.exp);
    bersihkan.run(Math.floor(Date.now() / 1000));
    return res.status(204).end();
  }

  return { register, login, logout };
}

// ---------- Sumber daya: catatan (CRUD, milik pengguna) ----------
export function createCatatanHandlers({ db }) {
  const daftar = db.prepare(
    "SELECT id, judul, isi, dibuat_pada, diperbarui_pada FROM catatan WHERE user_id = ? ORDER BY id DESC LIMIT 200",
  );
  const cariId = db.prepare(
    "SELECT id, user_id, judul, isi, dibuat_pada, diperbarui_pada FROM catatan WHERE id = ?",
  );
  const sisip = db.prepare("INSERT INTO catatan (user_id, judul, isi) VALUES (?, ?, ?)");
  const ubah = db.prepare(
    "UPDATE catatan SET judul = ?, isi = ?, diperbarui_pada = datetime('now') WHERE id = ?",
  );
  const hapus = db.prepare("DELETE FROM catatan WHERE id = ?");

  const tampil = ({ user_id, ...sisanya }) => sisanya;

  function bacaInput(body) {
    const judul = typeof body?.judul === "string" ? body.judul.trim() : "";
    const isi = body?.isi === undefined ? "" : body.isi;
    const detail = [];
    if (!judul || judul.length > 100) detail.push("judul wajib diisi (maksimal 100 karakter)");
    if (typeof isi !== "string" || isi.length > 2000) detail.push("isi harus berupa teks (maksimal 2000 karakter)");
    return { judul, isi, detail };
  }

  // Mengembalikan catatan milik pengguna. Bila tidak bisa, mengirim 400/404/403 lalu mengembalikan null.
  function ambilMilikSendiri(req, res) {
    if (!/^\d{1,15}$/.test(String(req.params.id))) {
      res.status(400).json({ error: "id harus berupa bilangan bulat." });
      return null;
    }
    const baris = cariId.get(Number(req.params.id));
    if (!baris) {
      res.status(404).json({ error: "Catatan tidak ditemukan." });
      return null;
    }
    if (baris.user_id !== req.user.id) {
      res.status(403).json({ error: "Anda tidak berhak mengakses catatan ini." });
      return null;
    }
    return baris;
  }

// memunculkan catatan pengguna agar muncul di halaman berikutnya.
   return {
    index(req, res) {
      const page = Number(req.query?.page ?? 1);
      if (!Number.isInteger(page) || page < 1 || page > 1000000) {
        return res.status(400).json({ error: "page harus bilangan bulat positif." });
      }
      return res.json(daftar.all(req.user.id, 200, (page - 1) * 200));
    },

    create(req, res) {
      const { judul, isi, detail } = bacaInput(req.body);
      if (detail.length > 0) return res.status(400).json({ error: "Data tidak valid.", detail });
      const info = sisip.run(req.user.id, judul, isi);
      return res.status(201).json(tampil(cariId.get(Number(info.lastInsertRowid))));
    },

    show(req, res) {
      const baris = ambilMilikSendiri(req, res);
      if (baris) res.json(tampil(baris));
    },

    replace(req, res) {
      const baris = ambilMilikSendiri(req, res);
      if (!baris) return;
      const { judul, isi, detail } = bacaInput(req.body);
      if (detail.length > 0) return res.status(400).json({ error: "Data tidak valid.", detail });
      ubah.run(judul, isi, baris.id);
      res.json(tampil(cariId.get(baris.id)));
    },

    destroy(req, res) {
      const baris = ambilMilikSendiri(req, res);
      if (!baris) return;
      hapus.run(baris.id);
      res.status(204).end();
    },
  };
}

// ---------- Endpoint khusus admin ----------
export function createAdminHandlers({ db }) {
  // Tidak pernah mengembalikan password_hash.
  const semuaPengguna = db.prepare(
    `SELECT u.id, u.email, u.role, u.created_at,
            (SELECT COUNT(*) FROM catatan c WHERE c.user_id = u.id) AS jumlah_catatan
       FROM users u ORDER BY u.id`,
  );

  return {
    listUsers(req, res) {
      const data = semuaPengguna.all();
      return res.json({ jumlah: data.length, data });
    },
  };
}
