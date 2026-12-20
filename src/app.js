import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { createSecurity } from "./security.js";
import { createAuth } from "./middleware.js";
import { createAuthHandlers, createCatatanHandlers, createAdminHandlers } from "./handlers.js";

// Meneruskan galat dari handler async ke penangan galat Express.
const bungkus = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

export function createApp({ db, config, security = createSecurity(config) }) {
  const app = express();
  app.use(helmet());
  app.use(express.json({ limit: "10kb" }));

  const { authenticate, requireRole } = createAuth({ db, security });
  const auth = createAuthHandlers({ db, security });
  const catatan = createCatatanHandlers({ db });
  const admin = createAdminHandlers({ db });

  // Pembatas percobaan untuk daftar dan masuk (per alamat IP).
  const pembatas = () =>
    rateLimit({
      windowMs: config.loginWindowMinutes * 60 * 1000,
      limit: config.loginMaxAttempts,
      standardHeaders: "draft-7",
      legacyHeaders: false,
      message: { error: "Terlalu banyak percobaan. Coba lagi nanti." },
    });

  app.get("/", (req, res) => res.json({ nama: "API Catatan", status: "ok" }));

  // Autentikasi
  app.post("/auth/register", pembatas(), bungkus(auth.register));
  app.post("/auth/login", pembatas(), bungkus(auth.login));
  app.post("/auth/logout", authenticate, auth.logout);

  // CRUD catatan (wajib login)
  app.get("/catatan", authenticate, catatan.index);
  app.post("/catatan", authenticate, catatan.create);
  app.get("/catatan/:id", authenticate, catatan.show);
  app.put("/catatan/:id", authenticate, catatan.replace);
  app.delete("/catatan/:id", authenticate, catatan.destroy);

  // Endpoint khusus admin
  app.get("/admin/users", authenticate, requireRole("admin"), admin.listUsers);

  app.use((req, res) => res.status(404).json({ error: "Rute tidak ditemukan." }));

  // Penangan galat: isi galat dan jejak tumpukan TIDAK dikirim ke klien.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err?.type === "entity.parse.failed") {
      return res.status(400).json({ error: "Body permintaan bukan JSON yang valid." });
    }
    if (err?.type === "entity.too.large") {
      return res.status(413).json({ error: "Body permintaan terlalu besar." });
    }
     if (err?.status >= 400 && err.status < 500) { //kesalahan klien dilaporkan sebagai kesalahan server.
      return res.status(err.status).json({ error: "Permintaan tidak dapat diproses." });
    }
    console.error("Galat tak terduga:", err);
    return res.status(500).json({ error: "Terjadi kesalahan pada server." });
  });

  return app;
}
