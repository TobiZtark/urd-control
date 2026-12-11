/**
 * Directory sync (SCIM 2.0). The company's directory (Microsoft Entra ID, Okta, OneLogin,
 * JumpCloud…) tells the control centre who's in the company and which groups they're in.
 *
 * A directory entry is a standing invitation, not an account: the person still signs in with
 * Google or Microsoft. Their sign-in is matched to the entry by their Microsoft account id when
 * the directory is the company's Entra tenant, or by an address the sign-in vouches for, the same
 * test as an emailed invitation. Accounts are never merged by email.
 *
 * When the directory turns someone off or removes them, they lose access here at once and their
 * machines stop being trusted. Owners are never removed or changed by the directory, so a
 * directory mistake can't lock a company out of its own control centre.
 */
import crypto from "node:crypto";
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import type { Req, Res, Router } from "./http.js";

type Role = "owner" | "admin" | "approver" | "viewer" | "member";
const RANK: Record<Role, number> = { member: 0, viewer: 1, approver: 2, admin: 3, owner: 4 };
type Audit = (orgId: string, actor: string, action: string, detail?: Record<string, unknown>) => Promise<unknown>;
export interface DirectorySettings {
  entraTenant: string | null;
  groupRoles: Array<{ group: string; role: Role }>;
}

const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR = "urn:ietf:params:scim:api:messages:2.0:Error";
const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const ACTOR = "directory sync";

const sha256 = (s: string) => crypto.createHash("sha256").update(s).digest("hex");
const newId = () => crypto.randomUUID();

function scim(status: number, body?: unknown): Res {
  return {
    status,
    headers: { "content-type": "application/scim+json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" },
    body: body === undefined ? "" : JSON.stringify(body),
  };
}
const fail = (status: number, detail: string, scimType?: string) => scim(status, { schemas: [ERROR], status: String(status), detail, ...(scimType ? { scimType } : {}) });

class ScimError extends Error {
  constructor(readonly status: number, message: string, readonly scimType?: string) {
    super(message);
  }
}

// --- Tokens ---

/** A new token for the company's directory to use. Replaces any earlier one. Shown once. */
export async function newScimToken(db: Db, orgId: string, by: string): Promise<string> {
  const token = `urd_scim_${crypto.randomBytes(32).toString("base64url")}`;
  await db.query(
    "INSERT INTO scim_tokens (org_id, token_hash, created_by) VALUES ($1, $2, $3) ON CONFLICT (org_id) DO UPDATE SET token_hash = $2, created_by = $3, created_at = now(), last_used_at = NULL",
    [orgId, sha256(token), by],
  );
  return token;
}

async function orgForToken(db: Db, req: Req): Promise<string | null> {
  const m = /^Bearer\s+(urd_scim_[\w-]{20,})$/i.exec(String(req.headers.authorization ?? ""));
  if (!m) return null;
  const row = (await db.query<{ org_id: string }>("UPDATE scim_tokens SET last_used_at = now() WHERE token_hash = $1 RETURNING org_id", [sha256(m[1]!)]))[0];
  return row?.org_id ?? null;
}

// --- People and groups as SCIM resources ---

interface UserRow {
  id: string;
  org_id: string;
  external_id: string | null;
  user_name: string;
  email: string;
  display_name: string;
  given_name: string;
  family_name: string;
  active: boolean;
  user_id: string | null;
  excluded: boolean;
  created_at: string;
  updated_at: string;
}
interface GroupRow {
  id: string;
  org_id: string;
  external_id: string | null;
  display_name: string;
  created_at: string;
  updated_at: string;
}

const iso = (t: string | Date) => new Date(t).toISOString();

function userResource(u: UserRow, base: string) {
  return {
    schemas: [USER_SCHEMA],
    id: u.id,
    ...(u.external_id ? { externalId: u.external_id } : {}),
    userName: u.user_name,
    displayName: u.display_name || undefined,
    name: { givenName: u.given_name || undefined, familyName: u.family_name || undefined },
    emails: u.email ? [{ value: u.email, type: "work", primary: true }] : [],
    active: u.active,
    meta: { resourceType: "User", created: iso(u.created_at), lastModified: iso(u.updated_at), location: `${base}/Users/${u.id}` },
  };
}

async function groupResource(db: Db, g: GroupRow, base: string, withMembers: boolean) {
  const members = withMembers
    ? await db.query<{ id: string; user_name: string }>("SELECT u.id, u.user_name FROM scim_members m JOIN scim_users u ON u.id = m.scim_user_id WHERE m.group_id = $1 ORDER BY u.user_name", [g.id])
    : [];
  return {
    schemas: [GROUP_SCHEMA],
    id: g.id,
    ...(g.external_id ? { externalId: g.external_id } : {}),
    displayName: g.display_name,
    ...(withMembers ? { members: members.map((m) => ({ value: m.id, display: m.user_name, $ref: `${base}/Users/${m.id}` })) } : {}),
    meta: { resourceType: "Group", created: iso(g.created_at), lastModified: iso(g.updated_at), location: `${base}/Groups/${g.id}` },
  };
}

/** The few filters directories use: attribute eq "value". */
function parseFilter(f: string | null, allowed: Record<string, string>): { column: string; value: string } | null {
  if (!f) return null;
  const m = /^\s*([\w.]+)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$/i.exec(f);
  if (!m) throw new ScimError(400, `Only filters like userName eq "someone@example.com" are supported`, "invalidFilter");
  const column = allowed[m[1]!.toLowerCase()];
  if (!column) throw new ScimError(400, `Filtering on ${m[1]} isn't supported`, "invalidFilter");
  return { column, value: m[2]!.replace(/\\(.)/g, "$1") };
}

const bool = (v: unknown): boolean | undefined => (typeof v === "boolean" ? v : typeof v === "string" ? (/^true$/i.test(v) ? true : /^false$/i.test(v) ? false : undefined) : undefined);
const text = (v: unknown, max = 300): string => (typeof v === "string" ? v.trim().slice(0, max) : "");

function primaryEmail(v: unknown): string {
  if (!Array.isArray(v)) return "";
  const list = v.filter((e): e is { value: string; primary?: unknown; type?: unknown } => !!e && typeof e === "object" && typeof (e as { value?: unknown }).value === "string");
  const e = list.find((x) => bool(x.primary)) ?? list.find((x) => x.type === "work") ?? list[0];
  return e ? e.value.trim().toLowerCase().slice(0, 300) : "";
}

/** The user fields a directory sent, in a full resource (POST, PUT). */
function userFields(b: Record<string, unknown>) {
  const name = (b.name && typeof b.name === "object" ? b.name : {}) as Record<string, unknown>;
  const userName = text(b.userName);
  if (!userName) throw new ScimError(400, "userName is required", "invalidValue");
  return {
    userName,
    externalId: text(b.externalId, 200) || null,
    displayName: text(b.displayName) || text(name.formatted),
    givenName: text(name.givenName),
    familyName: text(name.familyName),
    email: primaryEmail(b.emails) || (userName.includes("@") ? userName.toLowerCase() : ""),
    active: bool(b.active) ?? true,
  };
}

// --- What a directory change does here ---

/**
 * Bring this directory entry's effect up to date: link it to the person once they're known,
 * give them the role their groups map to, or take their access away if they're turned off.
 */
export async function applyEntry(db: Db, settings: (orgId: string) => Promise<DirectorySettings>, audit: Audit, scimUserId: string): Promise<void> {
  const u = (await db.query<UserRow>("SELECT * FROM scim_users WHERE id = $1", [scimUserId]))[0];
  if (!u || u.excluded) return;
  const st = await settings(u.org_id);
  // Already a person here with this Microsoft account (the directory is their Entra tenant): link now.
  if (!u.user_id && u.external_id && st.entraTenant) {
    const found = (await db.query<{ user_id: string }>("SELECT user_id FROM identities WHERE provider = 'microsoft' AND tenant = $1 AND subject = $2", [st.entraTenant, u.external_id]))[0];
    if (found && !(await db.query("SELECT 1 FROM scim_users WHERE org_id = $1 AND user_id = $2", [u.org_id, found.user_id])).length) {
      await db.query("UPDATE scim_users SET user_id = $2 WHERE id = $1", [u.id, found.user_id]);
      u.user_id = found.user_id;
    }
  }
  if (!u.user_id) return;
  const member = (await db.query<{ role: Role; source: string }>("SELECT role, source FROM memberships WHERE org_id = $1 AND user_id = $2", [u.org_id, u.user_id]))[0];
  if (!u.active) {
    if (!member) return;
    if (member.role === "owner") {
      await audit(u.org_id, ACTOR, "directory-owner-kept", { user: u.user_id, userName: u.user_name, why: "owners aren't removed by the directory" });
      return;
    }
    await removeAccess(db, u.org_id, u.user_id);
    await audit(u.org_id, ACTOR, "member-removed", { user: u.user_id, email: u.email || u.user_name, why: "turned off in the company's directory" });
    return;
  }
  const fromGroups = await roleFromDirectoryGroups(db, st, u.id);
  if (!member) {
    const role = fromGroups ?? "member";
    await db.query("INSERT INTO memberships (org_id, user_id, role, source) VALUES ($1, $2, $3, 'scim') ON CONFLICT (org_id, user_id) DO NOTHING", [u.org_id, u.user_id, role]);
    await audit(u.org_id, ACTOR, "member-joined", { user: u.user_id, email: u.email || u.user_name, role, via: "directory" });
    return;
  }
  // Groups decide the role, unless someone set it by hand here. Owners are never changed.
  if (member.role === "owner" || member.source === "invite") return;
  const role = fromGroups ?? "member";
  if (role !== member.role || member.source !== "scim") {
    await db.query("UPDATE memberships SET role = $3, source = 'scim' WHERE org_id = $1 AND user_id = $2", [u.org_id, u.user_id, role]);
    if (role !== member.role) await audit(u.org_id, ACTOR, "role-from-groups", { user: u.user_id, from: member.role, to: role });
  }
}

async function roleFromDirectoryGroups(db: Db, st: DirectorySettings, scimUserId: string): Promise<Role | null> {
  if (!st.groupRoles.length) return null;
  const groups = await db.query<{ external_id: string | null; display_name: string }>(
    "SELECT g.external_id, g.display_name FROM scim_members m JOIN scim_groups g ON g.id = m.group_id WHERE m.scim_user_id = $1",
    [scimUserId],
  );
  let best: Role | null = null;
  for (const map of st.groupRoles) {
    const hit = groups.some((g) => g.external_id === map.group || g.display_name.toLowerCase() === map.group.toLowerCase());
    if (hit && map.role !== "owner" && (!best || RANK[map.role] > RANK[best])) best = map.role;
  }
  return best;
}

/** Take someone's access away: membership, their machines' trust, and their sessions in this company. */
export async function removeAccess(db: Db, orgId: string, userId: string): Promise<void> {
  await db.tx(async (t) => {
    await t.query("DELETE FROM memberships WHERE org_id = $1 AND user_id = $2", [orgId, userId]);
    await t.query("UPDATE machines SET revoked_at = now() WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL", [orgId, userId]);
    await t.query("DELETE FROM sessions WHERE user_id = $1 AND org_id = $2", [userId, orgId]);
  });
}

/**
 * Someone signed in: join them to companies whose directory lists them and that they aren't in yet.
 * `vouched(orgId)` gives the address their sign-in vouches for in that company, or null.
 */
export async function joinFromDirectory(
  db: Db,
  settings: (orgId: string) => Promise<DirectorySettings>,
  audit: Audit,
  userId: string,
  who: { provider: string; tenant: string; subject: string; email: string },
  vouched: (orgId: string) => Promise<string | null>,
): Promise<void> {
  const candidates = await db.query<{ id: string; org_id: string; external_id: string | null; email: string; user_name: string }>(
    `SELECT id, org_id, external_id, email, user_name FROM scim_users
      WHERE active AND NOT excluded AND user_id IS NULL AND (external_id = $1 OR lower(email) = lower($2) OR lower(user_name) = lower($2))`,
    [who.subject, who.email],
  );
  for (const c of candidates) {
    if ((await db.query("SELECT 1 FROM scim_users WHERE org_id = $1 AND user_id = $2", [c.org_id, userId])).length) continue;
    const st = await settings(c.org_id);
    const byAccount = who.provider === "microsoft" && !!st.entraTenant && who.tenant === st.entraTenant && c.external_id === who.subject;
    const address = await vouched(c.org_id);
    const byAddress = !!address && (address === c.email.toLowerCase() || address === c.user_name.toLowerCase());
    if (!byAccount && !byAddress) continue;
    const linked = await db.query("UPDATE scim_users SET user_id = $2 WHERE id = $1 AND user_id IS NULL RETURNING id", [c.id, userId]);
    if (linked.length) await applyEntry(db, settings, audit, c.id);
  }
}

// --- The SCIM endpoints ---

export function scimApi(r: Router, db: Db, cfg: Config, h: { audit: Audit; settings: (orgId: string) => Promise<DirectorySettings>; log: (s: string) => void }) {
  const base = `${cfg.publicUrl}/scim/v2`;
  const apply = (id: string) => applyEntry(db, h.settings, h.audit, id);
  const affected = async (groupId: string) => (await db.query<{ scim_user_id: string }>("SELECT scim_user_id FROM scim_members WHERE group_id = $1", [groupId])).map((x) => x.scim_user_id);

  const route = (method: string, path: string, handler: (req: Req, org: string) => Promise<Res>) =>
    r.on(method, `/scim/v2${path}`, async (req) => {
      const org = await orgForToken(db, req);
      if (!org) return fail(401, "Missing or wrong token. Make a new one in the control centre's Settings.");
      try {
        return await handler(req, org);
      } catch (e) {
        if (e instanceof ScimError) return fail(e.status, e.message, e.scimType);
        h.log(`SCIM ${method} ${req.path}: ${(e as Error).message}`);
        return fail(500, "Something went wrong");
      }
    });
  const bodyOf = (req: Req): Record<string, unknown> => {
    try {
      const b = JSON.parse(req.body || "{}") as unknown;
      if (b && typeof b === "object" && !Array.isArray(b)) return b as Record<string, unknown>;
    } catch {
      /* fall through */
    }
    throw new ScimError(400, "The request body isn't a JSON object", "invalidSyntax");
  };
  const paging = (req: Req) => {
    const start = Math.max(1, Number(req.query.get("startIndex")) || 1);
    const count = Math.min(200, Math.max(0, Number(req.query.get("count") ?? 100) || 0));
    return { start, count };
  };
  const userIn = async (org: string, id: string) => {
    const u = (await db.query<UserRow>("SELECT * FROM scim_users WHERE id = $1 AND org_id = $2", [id, org]))[0];
    if (!u) throw new ScimError(404, "No such user");
    return u;
  };
  const groupIn = async (org: string, id: string) => {
    const g = (await db.query<GroupRow>("SELECT * FROM scim_groups WHERE id = $1 AND org_id = $2", [id, org]))[0];
    if (!g) throw new ScimError(404, "No such group");
    return g;
  };
  const nameTaken = async (org: string, userName: string, except?: string) =>
    (await db.query("SELECT 1 FROM scim_users WHERE org_id = $1 AND lower(user_name) = lower($2) AND id IS DISTINCT FROM $3", [org, userName, except ?? null])).length > 0;

  // What this server supports, for directories that ask.
  route("GET", "/ServiceProviderConfig", async () =>
    scim(200, {
      schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
      patch: { supported: true },
      bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
      filter: { supported: true, maxResults: 200 },
      changePassword: { supported: false },
      sort: { supported: false },
      etag: { supported: false },
      authenticationSchemes: [{ type: "oauthbearertoken", name: "Bearer token", description: "The token from the control centre's Settings" }],
    }),
  );
  route("GET", "/ResourceTypes", async () =>
    scim(200, {
      schemas: [LIST],
      totalResults: 2,
      Resources: [
        { schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "User", name: "User", endpoint: "/Users", schema: USER_SCHEMA },
        { schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "Group", name: "Group", endpoint: "/Groups", schema: GROUP_SCHEMA },
      ],
    }),
  );

  // --- Users ---
  route("GET", "/Users", async (req, org) => {
    const f = parseFilter(req.query.get("filter"), { username: "lower(user_name)", externalid: "external_id", id: "id", "emails.value": "lower(email)" });
    const { start, count } = paging(req);
    const where = f ? `AND ${f.column} = ${f.column.startsWith("lower") ? "lower($2)" : "$2"}` : "";
    const args = f ? [org, f.value] : [org];
    const total = Number((await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM scim_users WHERE org_id = $1 ${where}`, args))[0]!.n);
    const rows = await db.query<UserRow>(`SELECT * FROM scim_users WHERE org_id = $1 ${where} ORDER BY created_at, id OFFSET ${start - 1} LIMIT ${count}`, args);
    return scim(200, { schemas: [LIST], totalResults: total, startIndex: start, itemsPerPage: rows.length, Resources: rows.map((u) => userResource(u, base)) });
  });

  route("GET", "/Users/:id", async (req, org) => scim(200, userResource(await userIn(org, req.params.id!), base)));

  route("POST", "/Users", async (req, org) => {
    const f = userFields(bodyOf(req));
    if (await nameTaken(org, f.userName)) throw new ScimError(409, `${f.userName} is already here`, "uniqueness");
    const id = newId();
    await db.query(
      "INSERT INTO scim_users (id, org_id, external_id, user_name, email, display_name, given_name, family_name, active) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
      [id, org, f.externalId, f.userName, f.email, f.displayName, f.givenName, f.familyName, f.active],
    );
    await h.audit(org, ACTOR, "directory-user-added", { userName: f.userName, active: f.active });
    await apply(id);
    return scim(201, userResource(await userIn(org, id), base));
  });

  route("PUT", "/Users/:id", async (req, org) => {
    const u = await userIn(org, req.params.id!);
    const f = userFields(bodyOf(req));
    if (await nameTaken(org, f.userName, u.id)) throw new ScimError(409, `${f.userName} is already here`, "uniqueness");
    await db.query(
      "UPDATE scim_users SET external_id = $2, user_name = $3, email = $4, display_name = $5, given_name = $6, family_name = $7, active = $8, updated_at = now() WHERE id = $1",
      [u.id, f.externalId, f.userName, f.email, f.displayName, f.givenName, f.familyName, f.active],
    );
    if (u.active !== f.active) await h.audit(org, ACTOR, f.active ? "directory-user-turned-on" : "directory-user-turned-off", { userName: f.userName });
    await apply(u.id);
    return scim(200, userResource(await userIn(org, u.id), base));
  });

  route("PATCH", "/Users/:id", async (req, org) => {
    const u = await userIn(org, req.params.id!);
    const ops = patchOps(bodyOf(req));
    const next = { ...u };
    for (const op of ops) {
      if (op.op === "remove") {
        if (op.path === "externalid") next.external_id = null;
        else if (op.path === "displayname") next.display_name = "";
        continue;
      }
      // No path: the value is a set of attributes. With a path: one attribute.
      const pairs: Array<[string, unknown]> = op.path ? [[op.path, op.value]] : Object.entries((op.value ?? {}) as Record<string, unknown>).map(([k, v]) => [k.toLowerCase(), v]);
      for (const [path, value] of pairs) {
        if (path === "active") {
          const a = bool(value);
          if (a === undefined) throw new ScimError(400, "active must be true or false", "invalidValue");
          next.active = a;
        } else if (path === "username") next.user_name = text(value) || next.user_name;
        else if (path === "externalid") next.external_id = text(value, 200) || null;
        else if (path === "displayname") next.display_name = text(value);
        else if (path === "name.givenname") next.given_name = text(value);
        else if (path === "name.familyname") next.family_name = text(value);
        else if (path === "name" && value && typeof value === "object") {
          next.given_name = text((value as Record<string, unknown>).givenName) || next.given_name;
          next.family_name = text((value as Record<string, unknown>).familyName) || next.family_name;
        } else if (path === "emails") next.email = primaryEmail(value) || next.email;
        else if (/^emails(\[.*\])?\.value$/.test(path)) next.email = text(value).toLowerCase() || next.email;
        // Anything else (manager, department, phone…) isn't used here: accepted and ignored.
      }
    }
    if (next.user_name !== u.user_name && (await nameTaken(org, next.user_name, u.id))) throw new ScimError(409, `${next.user_name} is already here`, "uniqueness");
    await db.query(
      "UPDATE scim_users SET external_id = $2, user_name = $3, email = $4, display_name = $5, given_name = $6, family_name = $7, active = $8, updated_at = now() WHERE id = $1",
      [u.id, next.external_id, next.user_name, next.email, next.display_name, next.given_name, next.family_name, next.active],
    );
    if (u.active !== next.active) await h.audit(org, ACTOR, next.active ? "directory-user-turned-on" : "directory-user-turned-off", { userName: next.user_name });
    await apply(u.id);
    return scim(200, userResource(await userIn(org, u.id), base));
  });

  route("DELETE", "/Users/:id", async (req, org) => {
    const u = await userIn(org, req.params.id!);
    // Turn them off first, so the access goes; then forget the entry.
    await db.query("UPDATE scim_users SET active = false WHERE id = $1", [u.id]);
    await apply(u.id);
    await db.query("DELETE FROM scim_users WHERE id = $1", [u.id]);
    await h.audit(org, ACTOR, "directory-user-deleted", { userName: u.user_name });
    return scim(204);
  });

  // --- Groups ---
  route("GET", "/Groups", async (req, org) => {
    const f = parseFilter(req.query.get("filter"), { displayname: "lower(display_name)", externalid: "external_id", id: "id" });
    const { start, count } = paging(req);
    const where = f ? `AND ${f.column} = ${f.column.startsWith("lower") ? "lower($2)" : "$2"}` : "";
    const args = f ? [org, f.value] : [org];
    const withMembers = !/\bmembers\b/i.test(req.query.get("excludedAttributes") ?? "");
    const total = Number((await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM scim_groups WHERE org_id = $1 ${where}`, args))[0]!.n);
    const rows = await db.query<GroupRow>(`SELECT * FROM scim_groups WHERE org_id = $1 ${where} ORDER BY created_at, id OFFSET ${start - 1} LIMIT ${count}`, args);
    return scim(200, { schemas: [LIST], totalResults: total, startIndex: start, itemsPerPage: rows.length, Resources: await Promise.all(rows.map((g) => groupResource(db, g, base, withMembers))) });
  });

  route("GET", "/Groups/:id", async (req, org) => scim(200, await groupResource(db, await groupIn(org, req.params.id!), base, !/\bmembers\b/i.test(req.query.get("excludedAttributes") ?? ""))));

  const memberIds = async (org: string, v: unknown): Promise<string[]> => {
    const ids = (Array.isArray(v) ? v : v ? [v] : []).map((m) => (m && typeof m === "object" ? text((m as Record<string, unknown>).value, 100) : "")).filter(Boolean);
    if (!ids.length) return [];
    const known = await db.query<{ id: string }>(`SELECT id FROM scim_users WHERE org_id = $1 AND id = ANY($2::text[])`, [org, ids]);
    return known.map((k) => k.id);
  };
  const addMembers = async (groupId: string, ids: string[]) => {
    for (const id of ids) await db.query("INSERT INTO scim_members (group_id, scim_user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING", [groupId, id]);
  };

  route("POST", "/Groups", async (req, org) => {
    const b = bodyOf(req);
    const name = text(b.displayName);
    if (!name) throw new ScimError(400, "displayName is required", "invalidValue");
    const id = newId();
    await db.query("INSERT INTO scim_groups (id, org_id, external_id, display_name) VALUES ($1, $2, $3, $4)", [id, org, text(b.externalId, 200) || null, name]);
    const members = await memberIds(org, b.members);
    await addMembers(id, members);
    for (const m of members) await apply(m);
    await h.audit(org, ACTOR, "directory-group-added", { group: name, members: members.length });
    return scim(201, await groupResource(db, await groupIn(org, id), base, true));
  });

  route("PUT", "/Groups/:id", async (req, org) => {
    const g = await groupIn(org, req.params.id!);
    const b = bodyOf(req);
    const before = await affected(g.id);
    await db.query("UPDATE scim_groups SET display_name = $2, external_id = $3, updated_at = now() WHERE id = $1", [g.id, text(b.displayName) || g.display_name, text(b.externalId, 200) || g.external_id]);
    await db.query("DELETE FROM scim_members WHERE group_id = $1", [g.id]);
    const members = await memberIds(org, b.members);
    await addMembers(g.id, members);
    for (const m of new Set([...before, ...members])) await apply(m);
    return scim(200, await groupResource(db, await groupIn(org, g.id), base, true));
  });

  route("PATCH", "/Groups/:id", async (req, org) => {
    const g = await groupIn(org, req.params.id!);
    const touched = new Set<string>();
    for (const op of patchOps(bodyOf(req))) {
      const one = /^members\[value eq "([^"]+)"\]$/.exec(op.rawPath ?? "");
      if (op.path === "members" || one) {
        if (op.op === "remove") {
          const ids = one ? [one[1]!] : (await memberIds(org, op.value)).length ? await memberIds(org, op.value) : op.value === undefined ? await affected(g.id) : [];
          for (const id of ids) {
            await db.query("DELETE FROM scim_members WHERE group_id = $1 AND scim_user_id = $2", [g.id, id]);
            touched.add(id);
          }
        } else {
          const ids = await memberIds(org, op.value);
          if (op.op === "replace") {
            for (const id of await affected(g.id)) touched.add(id);
            await db.query("DELETE FROM scim_members WHERE group_id = $1", [g.id]);
          }
          await addMembers(g.id, ids);
          ids.forEach((id) => touched.add(id));
        }
      } else if (op.path === "displayname" || (!op.path && op.value && typeof op.value === "object")) {
        const v = op.path ? op.value : (op.value as Record<string, unknown>).displayName ?? (op.value as Record<string, unknown>).displayname;
        const name = text(v);
        if (name) {
          await db.query("UPDATE scim_groups SET display_name = $2, updated_at = now() WHERE id = $1", [g.id, name]);
          // A name the role mapping uses may have changed.
          for (const id of await affected(g.id)) touched.add(id);
        }
      } else if (op.path === "externalid") {
        await db.query("UPDATE scim_groups SET external_id = $2, updated_at = now() WHERE id = $1", [g.id, text(op.value, 200) || null]);
        for (const id of await affected(g.id)) touched.add(id);
      }
    }
    await db.query("UPDATE scim_groups SET updated_at = now() WHERE id = $1", [g.id]);
    for (const id of touched) await apply(id);
    // Entra asks for no body here; others accept one. 204 suits both.
    return scim(204);
  });

  route("DELETE", "/Groups/:id", async (req, org) => {
    const g = await groupIn(org, req.params.id!);
    const members = await affected(g.id);
    await db.query("DELETE FROM scim_groups WHERE id = $1", [g.id]);
    for (const m of members) await apply(m);
    await h.audit(org, ACTOR, "directory-group-deleted", { group: g.display_name });
    return scim(204);
  });
}

/** A PATCH request's operations, with op and path in lower case (directories vary: Replace, replace). */
function patchOps(b: Record<string, unknown>): Array<{ op: "add" | "replace" | "remove"; path: string | null; rawPath: string | null; value: unknown }> {
  if (Array.isArray(b.schemas) && !b.schemas.includes(PATCH)) throw new ScimError(400, "Not a PatchOp request", "invalidSyntax");
  const ops = b.Operations ?? b.operations;
  if (!Array.isArray(ops)) throw new ScimError(400, "Operations is required", "invalidSyntax");
  return ops.map((o) => {
    const op = String((o as Record<string, unknown>).op ?? "").toLowerCase();
    if (op !== "add" && op !== "replace" && op !== "remove") throw new ScimError(400, `Unknown op ${op}`, "invalidSyntax");
    const raw = typeof (o as Record<string, unknown>).path === "string" ? ((o as Record<string, unknown>).path as string).trim() : null;
    // Entra sometimes sends the full schema prefix on a path.
    const path = raw ? raw.replace(/^urn:ietf:params:scim:schemas:core:2\.0:(User|Group):/i, "").toLowerCase() : null;
    return { op, path, rawPath: raw, value: (o as Record<string, unknown>).value };
  });
}
