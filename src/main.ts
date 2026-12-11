/** Starting the control centre: read settings, open the database, bring it up to date, serve. */
import { createApp } from "./app.js";
import { configFromEnv } from "./config.js";
import { openDb } from "./db.js";
import { serve } from "./http.js";
import { mailer } from "./mail.js";
import { migrate } from "./schema.js";

const cfg = configFromEnv();
const log = (s: string) => console.log(`${new Date().toISOString()} ${s}`);
const db = await openDb(cfg.databaseUrl);
const version = await migrate(db);
const app = createApp(cfg, db, mailer({ resendApiKey: cfg.resendApiKey, from: cfg.mailFrom, log }), log);
const server = serve(app.router, { onError: (e) => log(`error: ${(e as Error).stack ?? e}`) });
server.listen(cfg.port, () => log(`Urd control centre on ${cfg.publicUrl} (port ${cfg.port}, schema ${version})`));
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => server.close(() => db.close().then(() => process.exit(0))));
