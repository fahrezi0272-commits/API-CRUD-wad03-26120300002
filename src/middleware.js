// authenticate: memastikan pengguna sudah login (401 bila belum).
// requireRole : memastikan pengguna punya peran yang tepat (403 bila tidak).
export function createAuth({ db, security }) {
  const cariPengguna = db.prepare("SELECT id, email, role FROM users WHERE id = ?");
  const cariDitolak = db.prepare("SELECT 1 AS ya FROM revoked_tokens WHERE jti = ?");

  function tolak401(res, pesan) {
    res.set("WWW-Authenticate", "Bearer");
    return res.status(401).json({ error: pesan });
  }

  function authenticate(req, res, next) {
    const [skema, token] = (req.headers.authorization ?? "").split(" ");
    if (skema !== "Bearer" || !token) {
      return tolak401(res, "Autentikasi diperlukan.");
    }

    // Satu pesan yang sama untuk token rusak, kedaluwarsa, sudah di-logout, atau pengguna terhapus.
    const pesanTokenBuruk = "Token tidak valid atau sudah kedaluwarsa.";

    let payload;
    try {
      payload = security.verifyToken(token);
    } catch {
      return tolak401(res, pesanTokenBuruk);
    }

    const idPengguna = Number(payload.sub);
    if (!payload.jti || !Number.isInteger(idPengguna) || cariDitolak.get(payload.jti)) {
      return tolak401(res, pesanTokenBuruk);
    }

    const pengguna = cariPengguna.get(idPengguna);
    if (!pengguna) return tolak401(res, pesanTokenBuruk);

    req.user = { id: pengguna.id, email: pengguna.email, role: pengguna.role };
    req.token = { jti: payload.jti, exp: payload.exp };
    next();
  }

  function requireRole(...peran) {
    return (req, res, next) => {
      if (peran.includes(req.user?.role)) return next();
      return res.status(403).json({ error: "Anda tidak berhak mengakses sumber daya ini." });
    };
  }

  return { authenticate, requireRole };
}
