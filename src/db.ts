/**
 * The database. Postgres in production (hosted, or a company's own server); PGlite, which is
 * Postgres compiled to run inside Node, for tests and small self-run setups. The same SQL runs
 * on both.
 */
import pg from "pg";

export interface Db {
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  /** Run several statements with no parameters (migrations). */
  exec(sql: string): Promise<void>;
  /** Run `fn` in a transaction: all of it happens, or none. */
  tx<T>(fn: (db: Db) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

export async function openDb(url: string): Promise<Db> {
  if (url.startsWith("postgres://") || url.startsWith("postgresql://")) return postgres(url);
  // pglite:/path/to/folder, or pglite:memory
  const where = url.replace(/^pglite:/, "");
  return pglite(where === "memory" || where === "" ? undefined : where);
}

function postgres(url: string): Db {
  const pool = new pg.Pool({ connectionString: url, max: 10 });
  const on = (client: pg.Pool | pg.PoolClient): Db => ({
    async query<T>(sql: string, params: unknown[] = []) {
      return (await client.query(sql, params)).rows as T[];
    },
    async exec(sql: string) {
      await client.query(sql);
    },
    async tx<T>(fn: (db: Db) => Promise<T>) {
      if ("release" in client) return fn(on(client)); // already in one
      const c = await pool.connect();
      try {
        await c.query("BEGIN");
        const r = await fn(on(c));
        await c.query("COMMIT");
        return r;
      } catch (e) {
        await c.query("ROLLBACK");
        throw e;
      } finally {
        c.release();
      }
    },
    close: () => pool.end(),
  });
  return on(pool);
}

async function pglite(dir?: string): Promise<Db> {
  const { PGlite } = await import("@electric-sql/pglite");
  const lite = await PGlite.create(dir);
  // PGlite runs one thing at a time; queue transactions so they never interleave.
  let chain: Promise<unknown> = Promise.resolve();
  const wrap = (q: { query: typeof lite.query; exec: typeof lite.exec }, inTx: boolean): Db => ({
    async query<T>(sql: string, params: unknown[] = []) {
      return (await q.query<T>(sql, params)).rows;
    },
    async exec(sql: string) {
      await q.exec(sql);
    },
    async tx<T>(fn: (db: Db) => Promise<T>) {
      if (inTx) return fn(wrap(q, true));
      const run = chain.then(() => lite.transaction((t) => fn(wrap(t as unknown as typeof q, true))));
      chain = run.catch(() => {});
      return run as Promise<T>;
    },
    close: () => lite.close(),
  });
  return wrap(lite, false);
}
