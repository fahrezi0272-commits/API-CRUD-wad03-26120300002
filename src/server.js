import dotenv from "dotenv";
import { loadConfig } from "./config.js";
import { openDb } from "./db.js";
import { createApp } from "./app.js";

dotenv.config({ quiet: true });

const config = loadConfig();
const db = openDb(config.dbPath);
const app = createApp({ db, config });

app.listen(config.port, () => {
  console.log(`API berjalan di http://localhost:${config.port}`);
});
