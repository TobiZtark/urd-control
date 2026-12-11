/**
 * The central record: every machine's record of what its agents did, in one place.
 *
 * Machines send their entries in order. Each is checked the way `urd verify` checks it on the
 * machine: its fingerprint is worked out again from its contents, it must link to the entry
 * before it, and its signature must match the machine's record key. Anything that doesn't fit
 * is refused and flagged, so what's stored here is what the machine wrote, unchanged.
 */
import crypto from "node:crypto";
import type { Db } from "./db.js";
import { json, type Req, type Res, type Router } from "./http.js";
import { verifyMachine, type Machine } from "./machines.js";

const GENESIS = "0".repeat(64);
const sha256 = (s: string) => crypto.createHash("sha256").update(s).digest("hex");

export interface RecordEntry {
  seq: number;
  ts: string;
  agent: string;
  session_id: string | null;
  cwd: string | null;
  tool: string;
  input: string;
  tier: string;
  decision: string;
  rules: string;
  summary: string;
  prev_hash: string;
  hash: string;
  sig: string | null;
}

/** The fingerprint of an entry, exactly as Urd works it out (src/ledger.ts, entryHash). */
export function entryHash(e: RecordEntry): string {
  return sha256(JSON.stringify([e.seq, e.ts, e.agent, e.session_id, e.cwd, e.tool, e.input, e.tier, e.decision, e.rules, e.summary, e.prev_hash]));
}

const isEntry = (e: unknown): e is RecordEntry => {
  const x = e as Record<string, unknown>;
  return (
    !!x &&
    Number.isSafeInteger(x.seq) &&
    (x.seq as number) > 0 &&
    ["ts", "agent", "tool", "input", "tier", "decision", "rules", "summary", "prev_hash", "hash"].every((k) => typeof x[k] === "string") &&
    (x.session_id === null || typeof x.session_id === "string") &&
    (x.cwd === null || typeof x.cwd === "string") &&
    (x.sig === null || x.sig === undefined || typeof x.sig === "string") &&
    /^[0-9a-f]{64}$/.test(x.hash as string) &&
    !Number.isNaN(Date.parse(x.ts as string))
  );
};

type MachineRecord = Machine & { record_key: string | null; record_generation: number; record_acked: string; record_hash: string | null; record_signed: boolean };

/**
 * Check a batch against what's stored. Returns the problem in words, or null when every
 * entry fits. Pure: easy to test, and nothing is stored unless all of it fits.
 */
export function checkBatch(entries: RecordEntry[], from: { acked: number; hash: string | null; signed: boolean; key: crypto.KeyObject | null }): string | null {
  let prev = from.acked === 0 ? GENESIS : from.hash;
  let signed = from.signed;
  let expect = from.acked + 1;
  for (const e of entries) {
    if (e.seq !== expect) return `Entry ${e.seq} arrived where entry ${expect} was expected`;
    if (e.prev_hash !== prev) return `Entry ${e.seq} doesn't link to entry ${e.seq - 1}: the record was changed or replaced`;
    if (entryHash(e) !== e.hash) return `Entry ${e.seq}'s contents don't match its fingerprint: it was changed after it was written`;
    if (e.sig) {
      if (!from.key) return `Entry ${e.seq} is signed, but the machine hasn't sent its record key`;
      let ok = false;
      try {
        ok = crypto.verify(null, Buffer.from(e.hash, "hex"), from.key, Buffer.from(e.sig, "base64"));
      } catch {
        ok = false;
      }
      if (!ok) return `Entry ${e.seq}'s signature doesn't match the machine's record key`;
      signed = true;
    } else if (signed) {
      return `Entry ${e.seq} isn't signed, though earlier entries were`;
    }
    prev = e.hash;
    expect++;
  }
  return null;
}

export function recordApi(r: Router, db: Db, h: { audit: (orgId: string, actor: string, action: string, detail?: Record<string, unknown>) => Promise<unknown> }) {
  const load = async (id: string) =>
    (await db.query<MachineRecord>("SELECT id, org_id, user_id, hostname, public_key, revoked_at, record_key, record_generation, record_acked, record_hash, record_signed FROM machines WHERE id = $1", [id]))[0]!;

  r.post("/api/v1/record", async (req: Req): Promise<Res> => {
    const m = await verifyMachine(db, req);
    if ("status" in m && "body" in m) return m;
    let body: { entries?: unknown };
    try {
      body = JSON.parse(req.body) as { entries?: unknown };
    } catch {
      return json(400, { error: "Bad request" });
    }
    const entries = Array.isArray(body.entries) ? body.entries : [];
    if (!entries.length || entries.length > 500 || !entries.every(isEntry)) return json(400, { error: "Send 1 to 500 record entries, each complete" });
    const mr = await load((m as Machine).id);
    let key: crypto.KeyObject | null = null;
    if (mr.record_key) {
      try {
        key = crypto.createPublicKey(mr.record_key);
      } catch {
        key = null;
      }
    }
    const acked = Number(mr.record_acked);
    // Already stored (a resend after a lost answer): say where we are.
    if ((entries[entries.length - 1] as RecordEntry).seq <= acked) return json(200, { acked });
    const fresh = (entries as RecordEntry[]).filter((e) => e.seq > acked);
    const problem = checkBatch(fresh, { acked, hash: mr.record_hash, signed: mr.record_signed, key });
    if (problem) {
      const first = await db.query("UPDATE machines SET record_problem = $2, record_alerted = false WHERE id = $1 AND record_problem IS DISTINCT FROM $2 RETURNING id", [mr.id, problem]);
      if (first.length) await h.audit(mr.org_id, "urd", "record-problem", { machine: mr.id, hostname: mr.hostname, problem });
      return json(422, { error: problem, acked });
    }
    const last = fresh[fresh.length - 1]!;
    await db.tx(async (t) => {
      // Stored only if nobody else stored entries in between (two requests at once).
      const moved = await t.query(
        "UPDATE machines SET record_acked = $2, record_hash = $3, record_signed = record_signed OR $4, record_problem = NULL, record_alerted = false WHERE id = $1 AND record_acked = $5 RETURNING id",
        [mr.id, last.seq, last.hash, fresh.some((e) => !!e.sig), acked],
      );
      if (!moved.length) throw Object.assign(new Error("busy"), { status: 409 });
      for (const e of fresh) {
        await t.query(
          `INSERT INTO record_entries (org_id, machine_id, generation, seq, ts, agent, session_id, cwd, tool, input, tier, decision, rules, summary, prev_hash, hash, sig)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
          [mr.org_id, mr.id, mr.record_generation, e.seq, e.ts, e.agent.slice(0, 200), e.session_id, e.cwd, e.tool.slice(0, 200), e.input, e.tier, e.decision, e.rules, e.summary, e.prev_hash, e.hash, e.sig ?? null],
        );
      }
    });
    return json(200, { acked: last.seq });
  });
}

/**
 * A machine sent its record key with a check-in. The first one is kept. A different one later
 * means a new record (Urd reinstalled, or the record replaced): it's kept apart, from entry 1,
 * and admins are told.
 */
export async function noteRecordKey(db: Db, m: { id: string; org_id: string; hostname: string }, pem: string, audit: (orgId: string, actor: string, action: string, detail?: Record<string, unknown>) => Promise<unknown>): Promise<void> {
  let key: crypto.KeyObject;
  try {
    key = crypto.createPublicKey(pem);
    if (key.asymmetricKeyType !== "ed25519") return;
  } catch {
    return;
  }
  const norm = key.export({ format: "pem", type: "spki" }).toString();
  const row = (await db.query<{ record_key: string | null }>("SELECT record_key FROM machines WHERE id = $1", [m.id]))[0];
  if (!row || row.record_key === norm) return;
  if (!row.record_key) {
    await db.query("UPDATE machines SET record_key = $2 WHERE id = $1 AND record_key IS NULL", [m.id, norm]);
    return;
  }
  await db.query(
    "UPDATE machines SET record_key = $2, record_generation = record_generation + 1, record_acked = 0, record_hash = NULL, record_signed = false, record_problem = $3 WHERE id = $1",
    [m.id, norm, "The machine started a new record (a new record key). Its earlier record is kept as it was."],
  );
  await audit(m.org_id, "urd", "record-restarted", { machine: m.id, hostname: m.hostname });
}
