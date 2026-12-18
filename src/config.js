// Membaca dan memeriksa pengaturan dari variabel lingkungan (.env).
// Server menolak berjalan bila JWT_SECRET kosong atau terlalu pendek,
// jadi tidak ada rahasia bawaan yang tertulis di kode.
export function loadConfig(env = process.env) {
  const secret = env.JWT_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error(
      "JWT_SECRET belum diisi di .env atau kurang dari 32 karakter. Lihat .env.example.",
    );
  }

  function angka(nama, bawaan, min, maks) {
    const mentah = env[nama];
    const nilai = mentah === undefined || mentah === "" ? bawaan : Number(mentah);
    if (!Number.isInteger(nilai) || nilai < min || nilai > maks) {
      throw new Error(`${nama} harus berupa bilangan bulat antara ${min} dan ${maks}.`);
    }
    return nilai;
  }

  return {
    port: angka("PORT", 3000, 1, 65535),
    dbPath: env.DB_PATH || "data.db",
    jwtSecret: secret,
    jwtExpiresIn: env.JWT_EXPIRES_IN || "1h",
    bcryptRounds: angka("BCRYPT_ROUNDS", 12, 4, 15),
    loginMaxAttempts: angka("LOGIN_MAX_ATTEMPTS", 10, 1, 1000),
    loginWindowMinutes: angka("LOGIN_WINDOW_MINUTES", 15, 1, 1440),
  };
}
