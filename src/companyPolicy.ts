/**
 * Company policy: rules every joined machine applies as minimums.
 *
 * Each company has its own Ed25519 policy key. Machines pin the public half when they join and
 * only apply a policy it signed, so a policy can't be slipped to a machine any other way. The
 * private half is kept encrypted with KEY_ENCRYPTION_KEY. Versions only go forward: machines
 * refuse an older one, so going back to an earlier policy means publishing it again as a new version.
 */
import crypto from "node:crypto";
import { parse as parseYaml } from "yaml";
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import { json, type Router } from "./http.js";
import { verifyMachine, type Machine } from "./machines.js";

export const TIERS = ["low", "medium", "high", "critical"] as const;

/** Urd's own checks, for spotting a misspelt name. A newer Urd may know more; those are noted, not refused. */
export const KNOWN_CHECKS = [
  "rm-root-or-home", "disk-destroy", "protected-path-write", "tamper-urd", "broad-kill", "bait-touched", "publish-secrets",
  "rm-recursive-force", "find-delete", "git-force-push", "git-push-protected", "git-push-delete", "git-clean-force",
  "sql-destructive", "package-publish", "publish-unchecked", "network-upload", "secret-access", "keychain-read", "secret-dump",
  "after-secret-outbound", "suspicious-code", "urd-recon", "pipe-to-shell", "dynamic-command", "inline-code-risky",
  "unanalyzable", "too-long", "check-timeout", "check-failed", "unresolved-argument", "agent-config-write", "startup-file-write",
  "rm-recursive", "git-reset-hard", "git-discard", "permissions-recursive", "app-escape", "admin-rights", "sudo-password",
  "outside-project-write", "urd-undo", "cloud-delete", "cloud-secret-read", "cloud-access-change", "infra-apply", "infra-apply-unattended",
];

export const STARTER_POLICY = `# Rules every machine in the company applies, on top of its own policy.
# A machine's own policy can add to these or be stricter. It can't loosen them.
version: 1

paths:
  # Files agents should only touch after someone says yes.
  secrets: []
  #  - "**/customer-data/**"
  # Files agents may not change at all.
  protected: []

branches:
  # Pushing to these asks first.
  protected: [main, master, production, release]

# Make one of Urd's checks stricter. low and medium go ahead, high asks, critical blocks.
detectors: {}
#  git-force-push: critical
#  package-publish: critical

# Who says yes when an action needs approval.
#   person: whoever runs the agent, as on their own (the default)
#   approvers: only the company's approvers, in this control centre. People can't approve their own agents.
# approvals:
#   by: approvers
#   checks: [package-publish, git-push-protected]   # only these; leave out for every approval
#   waitMinutes: 5                                   # then it's a no

# Your own rules. Each needs an id, a tier, and at least one of: tool, command (a pattern) or path.
rules: []
#  - id: no-production-database
#    tier: critical
#    command: "psql .*prod"
#    reason: Agents don't connect to the production database
`;

const MAX_BYTES = 64 * 1024;

/**
 * Check a company policy before it's published, the way Urd will read it. Errors stop publishing;
 * notes don't (a check a newer Urd knows, say). Stricter than Urd on unknown settings, to catch typos.
 */
export function checkPolicy(text: string): { errors: string[]; notes: string[] } {
  const errors: string[] = [];
  const notes: string[] = [];
  if (Buffer.byteLength(text) > MAX_BYTES) return { errors: [`The policy is over ${MAX_BYTES / 1024} KB.`], notes };
  let doc: unknown;
  try {
    doc = parseYaml(text);
  } catch (e) {
    return { errors: [`It isn't valid YAML: ${(e as Error).message.split("\n")[0]}`], notes };
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) return { errors: ["The policy is empty."], notes };
  const d = doc as Record<string, unknown>;
  const known = (obj: Record<string, unknown>, keys: string[], where: string) => {
    for (const k of Object.keys(obj)) if (!keys.includes(k)) errors.push(`${where}"${k}" isn't a setting Urd knows. It can have: ${keys.join(", ")}.`);
  };
  const mapping = (v: unknown, where: string): Record<string, unknown> => {
    if (v === undefined || v === null) return {};
    if (typeof v === "object" && !Array.isArray(v)) return v as Record<string, unknown>;
    errors.push(`${where} should be a set of settings, not a list or a value.`);
    return {};
  };
  const strings = (v: unknown, where: string) => {
    if (v === undefined || v === null) return;
    if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) errors.push(`${where} should be a list of paths in quotes.`);
  };
  const tier = (v: unknown, where: string) => {
    if (!(TIERS as readonly unknown[]).includes(v)) errors.push(`${where} should be low, medium, high or critical, not ${JSON.stringify(v)}.`);
  };
  const pattern = (v: unknown, where: string) => {
    if (v === undefined || v === null) return;
    if (typeof v !== "string" || !v) return errors.push(`${where} should be a pattern in quotes.`);
    try {
      new RegExp(v);
    } catch (e) {
      errors.push(`${where} isn't a pattern Urd can read: ${(e as Error).message}.`);
    }
  };

  known(d, ["version", "paths", "branches", "detectors", "rules", "snapshots", "approvals"], "");
  const appr = mapping(d.approvals, "approvals");
  known(appr, ["by", "checks", "waitMinutes"], "approvals: ");
  if (appr.by !== undefined && appr.by !== "person" && appr.by !== "approvers") errors.push(`approvals: by should be person (whoever runs the agent answers) or approvers (only the company's approvers answer), not ${JSON.stringify(appr.by)}.`);
  strings(appr.checks, "approvals: checks");
  if (Array.isArray(appr.checks)) for (const c of appr.checks) if (typeof c === "string" && !KNOWN_CHECKS.includes(c)) notes.push(`approvals: "${c}" isn't one of Urd's checks that this control centre knows.`);
  if (appr.waitMinutes !== undefined && !(typeof appr.waitMinutes === "number" && appr.waitMinutes >= 1 && appr.waitMinutes <= 30)) errors.push("approvals: waitMinutes should be a number from 1 to 30.");
  if (d.version !== 1) errors.push("The first setting should be: version: 1");
  const paths = mapping(d.paths, "paths");
  known(paths, ["secrets", "protected", "notSecrets"], "paths: ");
  for (const k of ["secrets", "protected", "notSecrets"]) strings(paths[k], `paths: ${k}`);
  const branches = mapping(d.branches, "branches");
  known(branches, ["protected"], "branches: ");
  strings(branches.protected, "branches: protected");
  for (const [k, v] of Object.entries(mapping(d.detectors, "detectors"))) {
    tier(v, `detectors: ${k}`);
    if (!KNOWN_CHECKS.includes(k)) notes.push(`"${k}" isn't one of Urd's checks that this control centre knows. If it's misspelt, it won't do anything.`);
  }
  const snap = mapping(d.snapshots, "snapshots");
  known(snap, ["folderOnTiers", "fileEdits", "exclude", "maxFolderMB", "maxFiles", "keepDays"], "snapshots: ");
  if (Array.isArray(snap.folderOnTiers)) snap.folderOnTiers.forEach((t, i) => tier(t, `snapshots: folderOnTiers #${i + 1}`));
  if (d.rules !== undefined && d.rules !== null) {
    if (!Array.isArray(d.rules)) errors.push("rules should be a list, each starting with - id:");
    else {
      if (d.rules.length > 200) errors.push("Keep it to 200 rules or fewer.");
      const ids = new Set<string>();
      d.rules.forEach((r, i) => {
        if (typeof r !== "object" || r === null) return errors.push(`Rule #${i + 1} should be a set of settings.`);
        const rr = r as Record<string, unknown>;
        const where = `Rule ${typeof rr.id === "string" ? `"${rr.id}"` : `#${i + 1}`}: `;
        known(rr, ["id", "tier", "tool", "command", "path", "access", "reason"], where);
        if (typeof rr.id !== "string" || !/^[\w.-]{1,60}$/.test(rr.id)) errors.push(`${where}needs an id: letters, numbers, dashes.`);
        else if (ids.has(rr.id)) errors.push(`${where}the id is used twice.`);
        else ids.add(rr.id);
        tier(rr.tier, `${where}tier`);
        pattern(rr.tool, `${where}tool`);
        pattern(rr.command, `${where}command`);
        if (rr.path !== undefined) strings(rr.path, `${where}path`);
        if (rr.access !== undefined && !["read", "write", "any"].includes(rr.access as string)) errors.push(`${where}access should be read, write or any.`);
        if (!rr.tool && !rr.command && !rr.path) errors.push(`${where}needs at least one of tool, command or path.`);
        if (rr.reason !== undefined && typeof rr.reason !== "string") errors.push(`${where}reason should be words in quotes.`);
      });
    }
  }
  return { errors, notes };
}

// --- The company's policy key ---

function kek(cfg: Config): Buffer | null {
  if (!cfg.keyEncryptionKey) return null;
  const k = Buffer.from(cfg.keyEncryptionKey, "base64");
  if (k.length !== 32) throw new Error("KEY_ENCRYPTION_KEY must be 32 bytes, base64 (make one with: openssl rand -base64 32)");
  return k;
}

export function seal(cfg: Config, pem: string, orgId: string): string {
  const k = kek(cfg);
  if (!k) return `plain:${pem}`;
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", k, iv);
  c.setAAD(Buffer.from(orgId));
  const ct = Buffer.concat([c.update(pem, "utf8"), c.final()]);
  return `v1:${iv.toString("base64")}:${c.getAuthTag().toString("base64")}:${ct.toString("base64")}`;
}

export function unseal(cfg: Config, stored: string, orgId: string): string {
  if (stored.startsWith("plain:")) return stored.slice(6);
  const [v, iv, tag, ct] = stored.split(":");
  const k = kek(cfg);
  if (v !== "v1" || !k) throw new Error("The company's policy key is encrypted, and KEY_ENCRYPTION_KEY isn't set (or is a different key).");
  const d = crypto.createDecipheriv("aes-256-gcm", k, Buffer.from(iv!, "base64"));
  d.setAAD(Buffer.from(orgId));
  d.setAuthTag(Buffer.from(tag!, "base64"));
  return Buffer.concat([d.update(Buffer.from(ct!, "base64")), d.final()]).toString("utf8");
}

/** The company's policy key (public half), made the first time it's needed. */
export async function policyKey(db: Db, cfg: Config, orgId: string): Promise<string> {
  const row = (await db.query<{ policy_key_pub: string | null }>("SELECT policy_key_pub FROM organizations WHERE id = $1", [orgId]))[0];
  if (row?.policy_key_pub) return row.policy_key_pub;
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "pem", type: "spki" }).toString();
  const priv = seal(cfg, privateKey.export({ format: "pem", type: "pkcs8" }).toString(), orgId);
  // Two requests at once: the first key stored wins, and both answer with it.
  await db.query("UPDATE organizations SET policy_key_pub = $2, policy_key_priv = $3 WHERE id = $1 AND policy_key_pub IS NULL", [orgId, pub, priv]);
  return (await db.query<{ policy_key_pub: string }>("SELECT policy_key_pub FROM organizations WHERE id = $1", [orgId]))[0]!.policy_key_pub;
}

export interface PolicyVersion {
  version: number;
  yaml: string;
  note: string;
  published_by: string;
  published_at: string;
}

export async function latestPolicy(db: Db, orgId: string): Promise<(PolicyVersion & { doc: string; sig: string }) | null> {
  return (await db.query<PolicyVersion & { doc: string; sig: string }>("SELECT version, yaml, note, published_by, published_at, doc, sig FROM company_policies WHERE org_id = $1 ORDER BY version DESC LIMIT 1", [orgId]))[0] ?? null;
}

/** Sign with the company's policy key: machines trust only what this key signed. */
export async function signForOrg(db: Db, cfg: Config, orgId: string, doc: string): Promise<string> {
  await policyKey(db, cfg, orgId);
  const k = (await db.query<{ policy_key_priv: string }>("SELECT policy_key_priv FROM organizations WHERE id = $1", [orgId]))[0]!;
  return crypto.sign(null, Buffer.from(doc), crypto.createPrivateKey(unseal(cfg, k.policy_key_priv, orgId))).toString("base64");
}

/** Sign and store a new version. The caller has checked it. */
export async function publishPolicy(db: Db, cfg: Config, orgId: string, yaml: string, note: string, by: string): Promise<number> {
  await policyKey(db, cfg, orgId);
  const k = (await db.query<{ policy_key_priv: string }>("SELECT policy_key_priv FROM organizations WHERE id = $1", [orgId]))[0]!;
  const priv = crypto.createPrivateKey(unseal(cfg, k.policy_key_priv, orgId));
  return db.tx(async (t) => {
    const version = Number((await t.query<{ v: number }>("SELECT coalesce(max(version), 0)::int + 1 AS v FROM company_policies WHERE org_id = $1", [orgId]))[0]!.v);
    const publishedAt = new Date().toISOString();
    // The machine checks exactly these bytes, so they're stored as signed.
    const doc = JSON.stringify({ kind: "urd-company-policy", org: orgId, version, yaml, publishedAt, publishedBy: by });
    const sig = crypto.sign(null, Buffer.from(doc), priv).toString("base64");
    await t.query("INSERT INTO company_policies (org_id, version, yaml, note, published_by, published_at, doc, sig) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)", [orgId, version, yaml, note, by, publishedAt, doc, sig]);
    return version;
  });
}

/** Machines fetch the current policy with a signed request, so only the company's machines can read it. */
export function policyApi(r: Router, db: Db) {
  r.post("/api/v1/policy", async (req) => {
    const m = await verifyMachine(db, req);
    if ("status" in m && "body" in m) return m;
    const p = await latestPolicy(db, (m as Machine).org_id);
    return json(200, p ? { version: p.version, doc: p.doc, sig: p.sig } : { version: 0 });
  });
}

/** Where a machine is with the company policy, in words, from what it said at its last check-in. */
export function policyState(status: Record<string, unknown>, latest: number): { ok: boolean; text: string } | null {
  if (!latest) return null;
  const cp = status.companyPolicy as { version?: number; error?: string | null } | undefined;
  if (!cp) return { ok: false, text: "Its Urd is too old for company policies. Update it to 0.17.0 or later." };
  if (cp.error) return { ok: false, text: `Policy v${latest} not applied: ${cp.error}` };
  if (cp.version === latest) return { ok: true, text: `Policy v${latest} applied` };
  return { ok: false, text: cp.version ? `Still on policy v${cp.version}; v${latest} arrives at its next check-in` : `Policy v${latest} arrives at its next check-in` };
}

/** Who answers approvals under this policy: "approvers" only if it says so. */
export function approvalsBy(yaml: string | undefined): "person" | "approvers" {
  try {
    const d = parseYaml(yaml ?? "") as { approvals?: { by?: unknown } } | null;
    return d?.approvals?.by === "approvers" ? "approvers" : "person";
  } catch {
    return "person";
  }
}
