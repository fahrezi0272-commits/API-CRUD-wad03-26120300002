// Satu-satunya berkas yang memakai bcrypt dan JWT.
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { randomUUID } from "node:crypto";

export function createSecurity(config) {
  // Hash palsu: dipakai agar waktu respons login tetap mirip walau email tidak terdaftar.
  const hashPalsu = bcrypt.hashSync("kata-sandi-palsu-untuk-menyamakan-waktu", config.bcryptRounds);

  return {
    hashPassword(plain) {
      return bcrypt.hash(plain, config.bcryptRounds);
    },

    async verifyPassword(plain, hash) {
      const cocok = await bcrypt.compare(plain, hash ?? hashPalsu);
      return hash ? cocok : false;
    },

    // Token berisi id pengguna (sub), id token (jti), dan masa berlaku (exp). Peran TIDAK disimpan
    // di token; peran selalu dibaca dari basis data agar perubahan peran langsung berlaku.
    signToken(userId) {
      const token = jwt.sign({}, config.jwtSecret, {
        algorithm: "HS256",
        subject: String(userId),
        expiresIn: config.jwtExpiresIn,
        jwtid: randomUUID(),
      });
      const { iat, exp } = jwt.decode(token);
      return { token, expiresIn: exp - iat };
    },

    // Hanya menerima HS256, sehingga token "alg: none" ditolak. Melempar galat bila tidak valid.
    verifyToken(token) {
      return jwt.verify(token, config.jwtSecret, { algorithms: ["HS256"] });
    },
  };
}
