/**
 * The machines' side: joining a company, and checking in.
 *
 * A machine joins with a one-time command an admin or its owner got from the control centre.
 * It sends the public half of a key it made for itself; every request after that is signed
 * with the private half, which never leaves the machine. Each signed request carries a time
 * that must be later than the last one, so a recorded request can't be sent again.
 */
import { postAlert } from "./alerts.js";
import crypto from "node:crypto";
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import { json, type Req, type Res, type Router } from "./http.js";
import { noteRecordKey } from "./record.js";
import { latestPolicy, policyKey } from "./companyPolicy.js";

export const HEARTBEAT_SECONDS = 60;
/** How far a machine's clock may be from ours. */
const CLOCK_SKEW_MS = 5 * 60_000;

const sha256 = (s: string) => crypto.createHash("sha256").update(s).digest("hex");

/** What a machine signs: the request, its time, and a fingerprint of its body. */
export function signingText(method: string, path: string, time: string, body: string): string {
  return `${method}\n${path}\n${time}\n${sha256(body)}`;
}

export interface Machine {
  id: string;
  org_id: string;
  user_id: string | null;
  hostname: string;
  public_key: string;
  revoked_at: string | null;
}

/** Check a signed request. Returns the machine, or an answer to send back instead. */
export async function verifyMachine(db: Db, req: Req): Promise<Machine | Res> {
  const id = String(req.headers["x-urd-machine"] ?? "");
  const time = String(req.headers["x-urd-time"] ?? "");
  const sig = String(req.headers["x-urd-signature"] ?? "");
  if (!id || !/^\d{13}$/.test(time) || !sig) return json(401, { error: "Not signed" });
  const m = (await db.query<Machine & { last_signed: string }>("SELECT id, org_id, user_id, hostname, public_key, revoked_at, last_signed FROM machines WHERE id = $1", [id]))[0];
  if (!m) return json(401, { error: "Unknown machine" });
  if (m.revoked_at) return json(403, { error: "This machine was removed from the company", revoked: true });
  const t = Number(time);
  if (Math.abs(Date.now() - t) > CLOCK_SKEW_MS) return json(401, { error: "The machine's clock is more than 5 minutes out", serverTime: Date.now() });
  let ok = false;
  try {
    const key = crypto.createPublicKey({ key: Buffer.from(m.public_key, "base64"), format: "der", type: "spki" });
    ok = crypto.verify(null, Buffer.from(signingText(req.method, req.path, time, req.body)), key, Buffer.from(sig, "base64"));
  } catch {
    ok = false;
  }
  if (!ok) return json(401, { error: "Bad signature" });
  // Strictly later than the last accepted request: a replayed one is refused.
  const moved = await db.query("UPDATE machines SET last_signed = $2 WHERE id = $1 AND last_signed < $2 RETURNING id", [id, t]);
  if (!moved.length) return json(409, { error: "Already seen" });
  return m;
}

const str = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");
const count = (v: unknown) => (typeof v === "number" && Number.isInteger(v) && v >= 0 && v < 1e9 ? v : 0);
function companyPolicyStatus(v: unknown): { version: number; latest: number; error: string | null } | undefined {
  if (!v || typeof v !== "object") return undefined;
  const c = v as Record<string, unknown>;
  return { version: count(c.version), latest: count(c.latest), error: str(c.error, 300) || null };
}

export function machineApi(r: Router, db: Db, cfg: Config, h: { audit: (orgId: string, actor: string, action: string, detail?: Record<string, unknown>) => Promise<unknown> }) {
  r.post("/api/v1/enroll", async (req) => {
    let b: Record<string, unknown>;
    try {
      b = JSON.parse(req.body) as Record<string, unknown>;
    } catch {
      return json(400, { error: "Bad request" });
    }
    const token = str(b.token, 200);
    const publicKey = str(b.publicKey, 200);
    try {
      const k = crypto.createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" });
      if (k.asymmetricKeyType !== "ed25519") throw new Error();
    } catch {
      return json(400, { error: "The machine's key must be an Ed25519 public key" });
    }
    const machineId = `mch_${crypto.randomBytes(10).toString("base64url")}`;
    // One use: the token is spent in the same step that adds the machine.
    const used = await db.tx(async (t) => {
      // A person's command works once. A cloud token works for its number of machines, until it expires or is revoked.
      const row = (await t.query<{ org_id: string; user_id: string; cloud: boolean; label: string | null }>(
        `UPDATE enroll_tokens SET
            used_at = CASE WHEN uses_left IS NULL THEN now() ELSE used_at END,
            machine_id = CASE WHEN uses_left IS NULL THEN $2 ELSE machine_id END,
            uses_left = CASE WHEN uses_left IS NULL THEN NULL ELSE uses_left - 1 END
          WHERE token_hash = $1 AND expires_at > now() AND revoked_at IS NULL AND ((uses_left IS NULL AND used_at IS NULL) OR uses_left > 0)
          RETURNING org_id, user_id, uses_left IS NOT NULL AS cloud, label`,
        [sha256(token), machineId],
      ))[0];
      if (!row) return null;
      // Still a member? Removed people's commands stop working.
      if (!(await t.query("SELECT 1 FROM memberships WHERE org_id = $1 AND user_id = $2", [row.org_id, row.user_id])).length) return null;
      await t.query(
        "INSERT INTO machines (id, org_id, user_id, hostname, os, urd_version, public_key, kind, label) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        [machineId, row.org_id, row.user_id, str(b.hostname, 120) || "unnamed", str(b.os, 120), str(b.urdVersion, 40), publicKey, row.cloud ? "cloud" : "person", row.label],
      );
      return row;
    });
    if (!used) return json(403, { error: "This command was already used, has run out, or expired. Get a new one from the control centre." });
    const org = (await db.query<{ name: string }>("SELECT name FROM organizations WHERE id = $1", [used.org_id]))[0]!;
    const who = (await db.query<{ email: string }>("SELECT email FROM users WHERE id = $1", [used.user_id]))[0];
    await h.audit(used.org_id, who?.email ?? used.user_id, "machine-enrolled", { machine: machineId, hostname: str(b.hostname, 120) });
    // The machine pins the company's policy key now, and only ever applies policies signed with it.
    return json(200, { machineId, org: { id: used.org_id, name: org.name }, controlUrl: cfg.publicUrl, heartbeatSeconds: HEARTBEAT_SECONDS, policyKey: await policyKey(db, cfg, used.org_id) });
  });

  r.post("/api/v1/heartbeat", async (req) => {
    const m = await verifyMachine(db, req);
    if ("status" in m && "body" in m) return m;
    const machine = m as Machine;
    let b: Record<string, unknown> = {};
    try {
      b = JSON.parse(req.body || "{}") as Record<string, unknown>;
    } catch {
      return json(400, { error: "Bad request" });
    }
    const st = (b.status && typeof b.status === "object" ? b.status : {}) as Record<string, unknown>;
    // Keep only what's shown, in known shapes: this is a machine talking, not a person.
    const status = {
      daemon: st.daemon === true,
      stopping: st.stopping === true,
      frozen: st.frozen === true,
      agents: typeof st.agents === "number" ? Math.min(Math.max(0, Math.round(st.agents)), 1000) : undefined,
      unchecked: typeof st.unchecked === "number" ? Math.min(Math.max(0, Math.round(st.unchecked)), 1000) : undefined,
      recordSeq: typeof st.recordSeq === "number" ? st.recordSeq : undefined,
      policy: str(st.policy, 80) || undefined,
      companyPolicy: companyPolicyStatus(st.companyPolicy),
    };
    await db.query(
      // Healthy again: a later problem gets a new alert.
      "UPDATE machines SET last_seen = now(), status = $2, alerted_at = CASE WHEN $6::boolean THEN NULL ELSE alerted_at END, urd_version = COALESCE(NULLIF($3, ''), urd_version), os = COALESCE(NULLIF($4, ''), os), hostname = COALESCE(NULLIF($5, ''), hostname) WHERE id = $1",
      [machine.id, JSON.stringify(status), str(b.urdVersion, 40), str(b.os, 120), str(b.hostname, 120), status.daemon],
    );
    if (typeof b.recordKey === "string" && b.recordKey.length < 1000) await noteRecordKey(db, { id: machine.id, org_id: machine.org_id, hostname: machine.hostname }, b.recordKey, h.audit);
    // Where to send the record from: the last entry stored here.
    const rec = (await db.query<{ record_acked: string }>("SELECT record_acked FROM machines WHERE id = $1", [machine.id]))[0]!;
    const latest = await latestPolicy(db, machine.org_id);
    return json(200, {
      ok: true,
      heartbeatSeconds: HEARTBEAT_SECONDS,
      recordFrom: Number(rec.record_acked),
      policyVersion: latest?.version ?? 0,
      // For machines that joined before company policies: they pin this at their first check-in.
      policyKey: await policyKey(db, cfg, machine.org_id),
    });
  });
}

/** How long without a check-in before a machine counts as quiet. */
export const QUIET_MINUTES = 30;

/**
 * Tell each company's owners and admins, once, about machines that went quiet or where Urd
 * stopped. Runs every few minutes. A machine that checks in healthy again is reset, so the
 * next problem is reported too.
 */
export async function alertUnhealthy(db: Db, cfg: Config, send: (m: { to: string; subject: string; text: string }) => Promise<void>, log: (s: string) => void = () => {}): Promise<number> {
  const rows = await db.query<{ id: string; org_id: string; org_name: string; hostname: string; email: string | null; stopped: boolean; last_seen: string }>(
    `UPDATE machines m SET alerted_at = now()
       FROM organizations o
      WHERE o.id = m.org_id AND m.revoked_at IS NULL AND m.alerted_at IS NULL AND m.last_seen IS NOT NULL
        -- Cloud machines come and go with scaling: going quiet, or Urd stopping as one shuts down, is normal for them.
        AND ((m.last_seen < now() - ($1 || ' minutes')::interval AND m.kind = 'person')
          OR ((m.status->>'daemon') = 'false' AND (m.kind = 'person' OR coalesce(m.status->>'stopping', 'false') <> 'true')))
      RETURNING m.id, m.org_id, o.name AS org_name, m.hostname, (SELECT email FROM users WHERE id = m.user_id) AS email,
                (m.status->>'daemon') = 'false' AS stopped, m.last_seen`,
    [String(QUIET_MINUTES)],
  );
  const byOrg = new Map<string, typeof rows>();
  for (const r of rows) byOrg.set(r.org_id, [...(byOrg.get(r.org_id) ?? []), r]);
  for (const [orgId, list] of byOrg) {
    const admins = await db.query<{ email: string }>("SELECT u.email FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.role IN ('owner', 'admin')", [orgId]);
    const lines = list.map((m) => `- ${m.hostname}${m.email ? ` (${m.email})` : ""}: ${m.stopped ? "Urd was stopped on it" : `no check-in for ${QUIET_MINUTES} minutes or more`}`);
    for (const a of list) await db.query("INSERT INTO audit (org_id, actor, action, detail) VALUES ($1, 'urd', $2, $3)", [orgId, a.stopped ? "urd-stopped" : "machine-quiet", JSON.stringify({ machine: a.id, hostname: a.hostname })]);
    const text =
      `${list.length === 1 ? "A machine" : `${list.length} machines`} in ${list[0]!.org_name} may not be protected by Urd:\n\n${lines.join("\n")}\n\n` +
      `A quiet machine may just be asleep or offline. If Urd was stopped, agents on it aren't being checked; ask its owner to start it again.\n\n${cfg.publicUrl}/machines`;
    await postAlert(db, cfg, orgId, { title: `${list.length === 1 ? `${list[0]!.hostname} may not be protected by Urd` : `${list.length} machines may not be protected by Urd`}`, lines: lines.map((l) => l.slice(2)), link: { label: "See machines", url: `${cfg.publicUrl}/machines` } }, log);
    for (const { email } of admins) {
      try {
        await send({ to: email, subject: `Urd: ${list.length === 1 ? `${list[0]!.hostname} needs a look` : `${list.length} machines need a look`}`, text });
      } catch (e) {
        log(`alert email to ${email} failed: ${(e as Error).message}`);
      }
    }
  }
  // Records that didn't check out: told once per problem.
  const broken = await db.query<{ id: string; org_id: string; org_name: string; hostname: string; record_problem: string }>(
    `UPDATE machines m SET record_alerted = true FROM organizations o
      WHERE o.id = m.org_id AND m.revoked_at IS NULL AND m.record_problem IS NOT NULL AND NOT m.record_alerted
      RETURNING m.id, m.org_id, o.name AS org_name, m.hostname, m.record_problem`,
  );
  for (const b of broken) {
    await postAlert(db, cfg, b.org_id, { title: `${b.hostname}'s record didn't check out`, lines: [b.record_problem], link: { label: "See machines", url: `${cfg.publicUrl}/machines` } }, log);
    const admins = await db.query<{ email: string }>("SELECT u.email FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.role IN ('owner', 'admin')", [b.org_id]);
    for (const { email } of admins) {
      try {
        await send({
          to: email,
          subject: `Urd: ${b.hostname}'s record needs a look`,
          text: `The record ${b.hostname} sent to ${b.org_name}'s control centre didn't check out:\n\n${b.record_problem}\n\nEntries that don't check out aren't stored. A reinstall of Urd explains a new record; anything else may mean the record on that machine was changed.\n\n${cfg.publicUrl}/machines`,
        });
      } catch (e) {
        log(`alert email to ${email} failed: ${(e as Error).message}`);
      }
    }
  }
  return rows.length + broken.length;
}
