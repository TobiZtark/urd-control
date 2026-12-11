/**
 * Approvals by role. When a company's policy says its approvers answer, a machine sends the
 * action here instead of asking the person at it. An approver answers in the console; the answer
 * is signed with the company's key and names the machine, the record entry and a fingerprint of
 * exactly what was asked, so the machine can check it and it can't be reused for anything else.
 *
 * Approvers can't answer their own machines' requests: that's the point of asking someone else.
 */
import crypto from "node:crypto";
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import { json, type Router } from "./http.js";
import { verifyMachine, type Machine } from "./machines.js";
import { signForOrg } from "./companyPolicy.js";
import { postAlert } from "./alerts.js";

type Send = (m: { to: string; subject: string; text: string }) => Promise<void>;
type Audit = (orgId: string, actor: string, action: string, detail?: Record<string, unknown>) => Promise<unknown>;

const str = (v: unknown, max: number) => (typeof v === "string" ? v.slice(0, max) : "");
const TIERS = new Set(["low", "medium", "high", "critical"]);

export interface ApprovalRequest {
  id: string;
  org_id: string;
  machine_id: string;
  seq: string;
  request: { tool: string; tier: string; what: string; summary: string; explain: string; agent: string; project: string; cwd: string | null; rules: string[] };
  created_at: string;
  expires_at: string;
  status: "waiting" | "allow" | "deny" | "expired";
  answered_by: string | null;
  answered_at: string | null;
  note: string | null;
  hostname: string;
  owner_id: string | null;
  owner_email: string | null;
}

export const APPROVAL_SELECT = `SELECT a.id, a.org_id, a.machine_id, a.seq, a.request, a.created_at, a.expires_at, a.status, a.answered_by, a.answered_at, a.note,
  m.hostname, m.user_id AS owner_id, u.email AS owner_email
  FROM approval_requests a JOIN machines m ON m.id = a.machine_id LEFT JOIN users u ON u.id = m.user_id`;

/** Requests nobody answered in time are expired, so they don't sit there looking answerable. */
export async function expireApprovals(db: Db): Promise<void> {
  await db.query("UPDATE approval_requests SET status = 'expired' WHERE status = 'waiting' AND expires_at <= now()");
}

/**
 * An approver's answer. Returns null if it was answered already, expired, or the approver may not
 * answer it; otherwise the answer, signed.
 */
export async function answerApproval(
  db: Db,
  cfg: Config,
  a: { orgId: string; id: string; userId: string; email: string; answer: "allow" | "deny"; note: string },
): Promise<{ ok: true } | { ok: false; why: string }> {
  await expireApprovals(db);
  const req = (await db.query<{ machine_id: string; seq: string; request_hash: string; status: string; owner_id: string | null; hostname: string }>(
    "SELECT a.machine_id, a.seq, a.request_hash, a.status, m.user_id AS owner_id, m.hostname FROM approval_requests a JOIN machines m ON m.id = a.machine_id WHERE a.id = $1 AND a.org_id = $2",
    [a.id, a.orgId],
  ))[0];
  if (!req) return { ok: false, why: "That request wasn't found." };
  if (req.status === "expired") return { ok: false, why: "That request ran out of time, so it was already denied. The person can try again." };
  if (req.status !== "waiting") return { ok: false, why: "Someone has already answered that request." };
  if (req.owner_id === a.userId) return { ok: false, why: "That request is from your own machine, so another approver has to answer it." };
  const answeredAt = new Date().toISOString();
  const note = a.note.trim().slice(0, 300);
  const doc = JSON.stringify({ kind: "urd-approval", org: a.orgId, machine: req.machine_id, seq: Number(req.seq), request: req.request_hash, answer: a.answer, by: a.email, note, at: answeredAt });
  const sig = await signForOrg(db, cfg, a.orgId, doc);
  // Only the first answer counts, even if two approvers press at once.
  const done = await db.query(
    "UPDATE approval_requests SET status = $2, answered_by = $3, answered_at = $4, note = $5, doc = $6, sig = $7 WHERE id = $1 AND status = 'waiting' AND expires_at > now() RETURNING id",
    [a.id, a.answer, a.email, answeredAt, note || null, doc, sig],
  );
  if (!done.length) return { ok: false, why: "Someone has already answered that request." };
  return { ok: true };
}

export function approvalApi(r: Router, db: Db, cfg: Config, h: { audit: Audit; send: Send; log: (s: string) => void }) {
  r.post("/api/v1/approvals", async (req) => {
    const m = await verifyMachine(db, req);
    if ("status" in m && "body" in m) return m;
    const machine = m as Machine;
    let b: Record<string, unknown>;
    try {
      b = JSON.parse(req.body) as Record<string, unknown>;
    } catch {
      return json(400, { error: "Bad request" });
    }
    const seq = b.seq;
    const waitMs = b.waitMs;
    if (typeof seq !== "number" || !Number.isInteger(seq) || seq < 1) return json(400, { error: "seq must be a record entry number" });
    if (typeof waitMs !== "number" || waitMs < 1000 || waitMs > 30 * 60_000) return json(400, { error: "waitMs must be from 1 second to 30 minutes" });
    const tier = str(b.tier, 20);
    if (!TIERS.has(tier)) return json(400, { error: "Unknown tier" });
    const request = {
      tool: str(b.tool, 100),
      tier,
      what: str(b.what, 600),
      summary: str(b.summary, 600),
      explain: str(b.explain, 400),
      agent: str(b.agent, 80),
      project: str(b.project, 200),
      cwd: str(b.cwd, 500) || null,
      rules: Array.isArray(b.rules) ? b.rules.filter((x): x is string => typeof x === "string").slice(0, 20).map((x) => x.slice(0, 60)) : [],
    };
    const id = `apr_${crypto.randomBytes(12).toString("base64url")}`;
    // The fingerprint of exactly what the machine sent: its answer must name it.
    const hash = crypto.createHash("sha256").update(req.body).digest("hex");
    await db.query(
      "INSERT INTO approval_requests (id, org_id, machine_id, seq, request, request_hash, expires_at) VALUES ($1, $2, $3, $4, $5, $6, now() + ($7 || ' milliseconds')::interval)",
      [id, machine.org_id, machine.id, seq, JSON.stringify(request), hash, String(Math.round(waitMs))],
    );
    // Tell the approvers, except the person whose machine is asking.
    const approvers = await db.query<{ email: string }>(
      `SELECT u.email FROM memberships mb JOIN users u ON u.id = mb.user_id
        WHERE mb.org_id = $1 AND mb.role IN ('owner', 'admin', 'approver') AND u.id IS DISTINCT FROM (SELECT user_id FROM machines WHERE id = $2)`,
      [machine.org_id, machine.id],
    );
    const owner = (await db.query<{ email: string | null }>("SELECT u.email FROM machines m LEFT JOIN users u ON u.id = m.user_id WHERE m.id = $1", [machine.id]))[0];
    const minutes = Math.max(1, Math.round(waitMs / 60_000));
    for (const a of approvers) {
      void h
        .send({
          to: a.email,
          subject: `Approval needed: ${request.explain || request.what}`.slice(0, 140),
          text: `${owner?.email ?? "Someone"}'s agent (${request.agent}) on ${machine.hostname} wants to:\n\n  ${request.what}\n\nWhy Urd asks: ${request.summary}\nProject: ${request.project}\n\nApprove or deny within ${minutes} minute${minutes === 1 ? "" : "s"}, or it's denied:\n${cfg.publicUrl}/approvals\n`,
        })
        .catch((e) => h.log(`emailing ${a.email} about an approval: ${(e as Error).message}`));
    }
    // Slack or Teams too: email is too slow for an agent that's waiting.
    void postAlert(db, cfg, machine.org_id, {
      title: `Approval needed: ${request.explain || request.what}`.slice(0, 200),
      lines: [`${owner?.email ?? "Someone"}'s agent (${request.agent}) on ${machine.hostname} wants to run:`, request.what.slice(0, 300), `Why Urd asks: ${request.summary}`, `Answer within ${minutes} minute${minutes === 1 ? "" : "s"}, or it's denied.`],
      link: { label: "Approve or deny", url: `${cfg.publicUrl}/approvals` },
    }, h.log).catch((e) => h.log(`approval alert: ${(e as Error).message}`));
    if (!approvers.length) h.log(`approval ${id}: ${machine.hostname}'s company has no other approvers, so it will be denied`);
    return json(200, { id, approvers: approvers.length });
  });

  r.post("/api/v1/approvals/answer", async (req) => {
    const m = await verifyMachine(db, req);
    if ("status" in m && "body" in m) return m;
    const machine = m as Machine;
    let b: Record<string, unknown>;
    try {
      b = JSON.parse(req.body) as Record<string, unknown>;
    } catch {
      return json(400, { error: "Bad request" });
    }
    const id = str(b.id, 60);
    const waitMs = Math.min(10_000, Math.max(0, Number(b.waitMs) || 0));
    const until = Date.now() + waitMs;
    // Wait a little for an answer, so machines don't have to ask over and over.
    for (;;) {
      await expireApprovals(db);
      const row = (await db.query<{ status: string; doc: string | null; sig: string | null }>("SELECT status, doc, sig FROM approval_requests WHERE id = $1 AND machine_id = $2", [id, machine.id]))[0];
      if (!row) return json(404, { error: "No such request from this machine" });
      if (row.status === "allow" || row.status === "deny") return json(200, { status: row.status, doc: row.doc, sig: row.sig });
      if (row.status === "expired" || Date.now() >= until) return json(200, { status: row.status });
      await new Promise((t) => setTimeout(t, 400));
    }
  });
}
