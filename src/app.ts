/**
 * The control centre: companies, people, sign-in, enrolment and machines.
 *
 * Who can do what is decided here, on the server, for every request: the pages only show what
 * a role may do. Every change is written to the company's activity log.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import { cookie, form, html, json, page, redirect, Router, text, type Req, type Res } from "./http.js";
import type { Mailer } from "./mail.js";
import { finishSignIn, randomToken, startSignIn, type ProviderName, type SignedIn } from "./oidc.js";
import { layout, notice, ROLE_HINTS, ROLE_WORDS, ROLES, when, type Role } from "./views.js";
import { machineApi } from "./machines.js";
import { recordApi } from "./record.js";
import { channels, CHANNEL_NAMES, checkWebhook, postAlert, setChannel, type ChannelKind } from "./alerts.js";
import { joinFromDirectory, newScimToken, scimApi, type DirectorySettings } from "./scim.js";
import { answerApproval, APPROVAL_SELECT, approvalApi, expireApprovals, type ApprovalRequest } from "./approvals.js";
import { approvalsBy, checkPolicy, latestPolicy, policyApi, policyState, publishPolicy, STARTER_POLICY, type PolicyVersion } from "./companyPolicy.js";

export interface OrgSettings {
  /** Google Workspace domains whose people may enrol themselves. */
  domains: string[];
  /** The company's Microsoft Entra tenant id: only its accounts may enrol themselves. */
  entraTenant: string | null;
  /** Let people with a company account enrol without an invitation. */
  selfEnroll: boolean;
  /** Entra group id → role, applied when people sign in with Microsoft. */
  groupRoles: Array<{ group: string; role: Role }>;
}
export const DEFAULT_SETTINGS: OrgSettings = { domains: [], entraTenant: null, selfEnroll: false, groupRoles: [] };

export interface Org {
  id: string;
  name: string;
  slug: string;
  settings: OrgSettings;
}
interface User {
  id: string;
  email: string;
  name: string;
}
interface Session {
  user: User;
  idHash: string;
  org: Org | null;
  role: Role | null;
  /** How they signed in this time, kept with the session for 30 minutes. */
  signin: (SignedIn & { at: number }) | null;
}

const SESSION_DAYS = 14;
export const sha256 = (s: string) => crypto.createHash("sha256").update(s).digest("hex");
const id = (prefix: string) => `${prefix}_${crypto.randomBytes(10).toString("base64url")}`;
const RANK: Record<Role, number> = { member: 0, viewer: 1, approver: 2, admin: 3, owner: 4 };
export const atLeast = (r: Role | null, min: Role) => !!r && RANK[r] >= RANK[min];

export interface App {
  router: Router;
}

export function createApp(cfg: Config, db: Db, mail: Mailer, log: (s: string) => void = () => {}): App {
  const r = new Router();
  const secure = cfg.publicUrl.startsWith("https://");
  const COOKIE = secure ? "__Host-urd" : "urd_session";
  const publicOrigin = new URL(cfg.publicUrl).origin;

  // --- Static files ---
  // dist/src/app.js → the project folder's public/
  const pub = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "public");
  const TYPES: Record<string, string> = { ".css": "text/css; charset=utf-8", ".woff2": "font/woff2", ".svg": "image/svg+xml" };
  const staticFile = (file: string): Res => {
    const p = path.join(pub, file);
    if (!p.startsWith(pub + path.sep) || !fs.existsSync(p)) return text(404, "Not found");
    return { status: 200, headers: { "content-type": TYPES[path.extname(p)] ?? "application/octet-stream", "cache-control": "public, max-age=3600" }, body: fs.readFileSync(p) };
  };
  r.get("/app.css", () => staticFile("app.css"));
  r.get("/fonts/:file", (q) => staticFile(path.join("fonts", q.params.file!)));
  r.get("/healthz", async () => (await db.query("SELECT 1"), json(200, { ok: true })));

  // --- Helpers ---
  const audit = (orgId: string, actor: string, action: string, detail: Record<string, unknown> = {}) =>
    db.query("INSERT INTO audit (org_id, actor, action, detail) VALUES ($1, $2, $3, $4)", [orgId, actor, action, JSON.stringify(detail)]);

  const orgOf = (row: { id: string; name: string; slug: string; settings: unknown }): Org => ({
    id: row.id,
    name: row.name,
    slug: row.slug,
    settings: { ...DEFAULT_SETTINGS, ...((row.settings as Partial<OrgSettings>) ?? {}) },
  });

  async function session(req: Req): Promise<Session | null> {
    const token = req.cookies[COOKIE];
    if (!token) return null;
    const idHash = sha256(token);
    const rows = await db.query<{ user_id: string; email: string; name: string; org_id: string | null; signin: (SignedIn & { at: number }) | null }>(
      "SELECT s.user_id, u.email, u.name, s.org_id, s.signin FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = $1 AND s.expires_at > now()",
      [idHash],
    );
    const s = rows[0];
    if (!s) return null;
    let org: Org | null = null;
    let role: Role | null = null;
    const m = await db.query<{ id: string; name: string; slug: string; settings: unknown; role: Role }>(
      `SELECT o.id, o.name, o.slug, o.settings, m.role FROM memberships m JOIN organizations o ON o.id = m.org_id
       WHERE m.user_id = $1 ORDER BY (o.id = $2) DESC, m.created_at LIMIT 1`,
      [s.user_id, s.org_id ?? ""],
    );
    if (m[0]) {
      org = orgOf(m[0]);
      role = m[0].role;
    }
    const signin = s.signin && Date.now() - s.signin.at < 30 * 60_000 ? s.signin : null;
    return { user: { id: s.user_id, email: s.email, name: s.name }, idHash, org, role, signin };
  }

  /** Changes come only from the control centre's own pages: browsers always send Origin with a form POST. */
  const fromHere = (req: Req) => req.headers.origin === publicOrigin;

  type Guarded = (req: Req, s: Session & { org: Org; role: Role }) => Promise<Res> | Res;
  /** Signed in, in a company, with at least this role; and for changes, from these pages. */
  const guard = (min: Role, h: Guarded) => async (req: Req): Promise<Res> => {
    const s = await session(req);
    if (!s) return redirect(`/signin?next=${encodeURIComponent(req.path)}`);
    if (!s.org || !s.role) return redirect("/");
    if (req.method === "POST" && !fromHere(req)) return text(403, "This change has to come from the control centre's own pages.");
    if (!atLeast(s.role, min)) return page(layout({ title: "Not allowed", user: s.user, org: s.org, role: s.role }, html`<h1>You can't see this page</h1><p class="lede">It needs the ${ROLE_WORDS[min]} role or above. Ask an admin of ${s.org.name}.</p>`), 403);
    return h(req, s as Session & { org: Org; role: Role });
  };

  const frame = (s: Session, title: string, here?: string) => ({ title, user: s.user, org: s.org, role: s.role, here });

  // --- Sign-in ---
  const providers = (["google", "microsoft"] as ProviderName[]).filter((p) => cfg.providers[p]);
  const LABEL: Record<ProviderName, string> = { google: "Google", microsoft: "Microsoft" };
  const safeNext = (n: string | null) => (n && n.startsWith("/") && !n.startsWith("//") && !n.startsWith("/\\") ? n : "/");

  r.get("/signin", async (req) => {
    const next = safeNext(req.query.get("next"));
    const error = req.query.get("error");
    return page(
      layout(
        { title: "Sign in" },
        html`<div class="signin card stack">
          <h1>Urd</h1>
          <p class="lede">See and control what AI agents do on your company's machines.</p>
          ${notice("bad", error)}
          ${providers.length
            ? providers.map((p) => html`<a class="btn ${p === providers[0] ? "go" : ""}" href="/login/${p}?next=${encodeURIComponent(next)}">Sign in with ${LABEL[p]}</a>`)
            : html`<p class="notice bad">No sign-in is set up yet. Set GOOGLE_CLIENT_ID or MICROSOFT_CLIENT_ID; see the README.</p>`}
        </div>`,
      ),
    );
  });

  r.get("/login/:provider", async (req) => {
    const name = req.params.provider as ProviderName;
    const p = cfg.providers[name];
    if (!p) return text(404, "Not found");
    const start = startSignIn(p, `${cfg.publicUrl}/auth/${name}`);
    await db.query("DELETE FROM login_states WHERE created_at < now() - interval '15 minutes'");
    await db.query("INSERT INTO login_states (state, provider, verifier, nonce, next) VALUES ($1, $2, $3, $4, $5)", [start.state, name, start.verifier, start.nonce, safeNext(req.query.get("next"))]);
    return redirect(start.url);
  });

  r.get("/auth/:provider", async (req) => {
    const name = req.params.provider as ProviderName;
    const p = cfg.providers[name];
    if (!p) return text(404, "Not found");
    const state = req.query.get("state") ?? "";
    const rows = await db.query<{ verifier: string; nonce: string; next: string; provider: string }>(
      "DELETE FROM login_states WHERE state = $1 AND created_at > now() - interval '15 minutes' RETURNING verifier, nonce, next, provider",
      [state],
    );
    const st = rows[0];
    if (!st || st.provider !== name) return redirect("/signin?error=" + encodeURIComponent("That sign-in took too long or was already used. Try again."));
    if (req.query.get("error")) return redirect("/signin?error=" + encodeURIComponent(`${LABEL[name]} didn't sign you in: ${req.query.get("error_description") ?? req.query.get("error")}`));
    let who: SignedIn;
    try {
      who = await finishSignIn(name, p, `${cfg.publicUrl}/auth/${name}`, req.query.get("code") ?? "", st.verifier, st.nonce);
    } catch (e) {
      return redirect("/signin?error=" + encodeURIComponent((e as Error).message));
    }
    const user = await userFor(who);
    await applyGroupRoles(user.id, who);
    // Listed in a company's directory: join it now, with the role from their directory groups.
    await joinFromDirectory(db, directorySettings, audit, user.id, who, async (orgId) => {
      const o = await orgById(orgId);
      return o ? trustedEmail(who, o) : null;
    });
    const token = randomToken();
    // How they signed in goes with the session, for the next step (joining or enrolling) to check.
    await db.query("INSERT INTO sessions (id_hash, user_id, expires_at, signin) VALUES ($1, $2, now() + ($3 || ' days')::interval, $4)", [sha256(token), user.id, String(SESSION_DAYS), JSON.stringify({ ...who, at: Date.now() })]);
    return redirect(st.next, { "set-cookie": cookie(COOKIE, token, { maxAge: SESSION_DAYS * 86400, secure }) });
  });

  async function userFor(who: SignedIn): Promise<User> {
    return db.tx(async (t) => {
      const found = await t.query<User>(
        "SELECT u.id, u.email, u.name FROM identities i JOIN users u ON u.id = i.user_id WHERE i.provider = $1 AND i.tenant = $2 AND i.subject = $3",
        [who.provider, who.tenant, who.subject],
      );
      if (found[0]) {
        await t.query("UPDATE users SET name = $2 WHERE id = $1 AND name = ''", [found[0].id, who.name]);
        return found[0];
      }
      // A new account: always a new person. Linking accounts by email is how takeovers happen.
      const u: User = { id: id("usr"), email: who.email, name: who.name };
      await t.query("INSERT INTO users (id, email, name) VALUES ($1, $2, $3)", [u.id, u.email, u.name]);
      await t.query("INSERT INTO identities (provider, tenant, subject, user_id, email) VALUES ($1, $2, $3, $4, $5)", [who.provider, who.tenant, who.subject, u.id, who.email]);
      return u;
    });
  }

  const orgById = async (orgId: string): Promise<Org | null> => {
    const row = (await db.query<{ id: string; name: string; slug: string; settings: unknown }>("SELECT id, name, slug, settings FROM organizations WHERE id = $1", [orgId]))[0];
    return row ? orgOf(row) : null;
  };
  const directorySettings = async (orgId: string): Promise<DirectorySettings> => {
    const o = await orgById(orgId);
    return { entraTenant: o?.settings.entraTenant ?? null, groupRoles: o?.settings.groupRoles ?? [] };
  };

  /** An address the sign-in vouches for: Google's when verified, Microsoft's only from the company's own tenant. */
  const trustedEmail = (who: SignedIn, org: Org): string | null => {
    if (who.provider === "google") return who.emailVerified ? who.email.toLowerCase() : null;
    return org.settings.entraTenant && who.tenant === org.settings.entraTenant ? who.email.toLowerCase() : null;
  };

  /** Entra groups decide roles for people who joined through company sign-in. Never touches owners. */
  async function applyGroupRoles(userId: string, who: SignedIn) {
    if (who.provider !== "microsoft" || !who.groups) return;
    const orgs = await db.query<{ id: string; settings: unknown; role: Role; source: string }>(
      "SELECT o.id, o.settings, m.role, m.source FROM memberships m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = $1",
      [userId],
    );
    for (const o of orgs) {
      const st = orgOf({ id: o.id, name: "", slug: "", settings: o.settings }).settings;
      if (st.entraTenant !== who.tenant || o.source !== "sso" || o.role === "owner") continue;
      const role = roleFromGroups(st, who.groups) ?? "member";
      if (role !== o.role) {
        await db.query("UPDATE memberships SET role = $3 WHERE org_id = $1 AND user_id = $2", [o.id, userId, role]);
        await audit(o.id, who.email, "role-from-groups", { user: userId, from: o.role, to: role });
      }
    }
  }
  const roleFromGroups = (st: OrgSettings, groups: string[] | undefined): Role | null => {
    let best: Role | null = null;
    for (const g of st.groupRoles) if (groups?.includes(g.group) && g.role !== "owner" && (!best || RANK[g.role] > RANK[best])) best = g.role;
    return best;
  };

  r.post("/logout", async (req) => {
    const s = await session(req);
    if (s) await db.query("DELETE FROM sessions WHERE id_hash = $1", [s.idHash]);
    return redirect("/signin", { "set-cookie": cookie(COOKIE, "", { maxAge: 0, secure }) });
  });

  // --- Home: create a company, or the overview ---
  r.get("/", async (req) => {
    const s = await session(req);
    if (!s) return redirect("/signin");
    if (!s.org) {
      return page(
        layout(
          frame(s, "Get started"),
          cfg.openSignup
            ? html`<div class="head"><div><h1>Set up your company</h1><p class="lede">Create your company's control centre. You'll be its owner, and can invite others next.</p></div></div>
              <form class="card stack" method="post" action="/orgs">
                <label>Company name<input type="text" name="name" required maxlength="80" autocomplete="organization"></label>
                <button class="btn go" type="submit">Create</button>
              </form>`
            : html`<h1>You're not in a company yet</h1><p class="lede">Ask an admin to invite ${s.user.email}, or use the enrolment link your company gave you.</p>`,
        ),
      );
    }
    const [m] = await db.query<{ total: number; seen: number; quiet: number; revoked: number }>(
      `SELECT count(*) FILTER (WHERE revoked_at IS NULL)::int AS total,
              count(*) FILTER (WHERE revoked_at IS NULL AND last_seen > now() - interval '15 minutes')::int AS seen,
              count(*) FILTER (WHERE revoked_at IS NULL AND (last_seen IS NULL OR last_seen <= now() - interval '15 minutes'))::int AS quiet,
              count(*) FILTER (WHERE revoked_at IS NOT NULL)::int AS revoked
         FROM machines WHERE org_id = $1 ${s.role === "member" ? "AND user_id = $2" : ""}`,
      s.role === "member" ? [s.org.id, s.user.id] : [s.org.id],
    );
    const [p] = await db.query<{ people: number }>("SELECT count(*)::int AS people FROM memberships WHERE org_id = $1", [s.org.id]);
    return page(
      layout(
        frame(s, "Overview", "/"),
        html`<div class="head"><div><h1>${s.org.name}</h1><p class="lede">${m!.total ? "Machines running Urd, and how they're doing." : "No machines yet. Install Urd on the first one to see it here."}</p></div>
          <a class="btn go" href="/install">Add a machine</a></div>
        <div class="counts">
          <div><b>${m!.total}</b><span>machines</span></div>
          <div><b>${m!.seen}</b><span>checked in recently</span></div>
          <div class="${m!.quiet ? "warn" : ""}"><b>${m!.quiet}</b><span>not heard from in 15 minutes</span></div>
          ${atLeast(s.role, "viewer") ? html`<div><b>${p!.people}</b><span>people</span></div>` : ""}
        </div>`,
      ),
    );
  });

  r.post("/orgs", async (req) => {
    const s = await session(req);
    if (!s) return redirect("/signin");
    if (!fromHere(req)) return text(403, "This change has to come from the control centre's own pages.");
    if (!cfg.openSignup) return text(403, "Creating companies is turned off here.");
    const name = (form(req).get("name") ?? "").trim().slice(0, 80);
    if (!name) return redirect("/");
    const org: Org = { id: id("org"), name, slug: await freeSlug(name), settings: DEFAULT_SETTINGS };
    await db.tx(async (t) => {
      await t.query("INSERT INTO organizations (id, name, slug, settings) VALUES ($1, $2, $3, $4)", [org.id, org.name, org.slug, JSON.stringify(org.settings)]);
      await t.query("INSERT INTO memberships (org_id, user_id, role, source) VALUES ($1, $2, 'owner', 'owner')", [org.id, s.user.id]);
      await t.query("UPDATE sessions SET org_id = $2 WHERE id_hash = $1", [s.idHash, org.id]);
    });
    await audit(org.id, s.user.email, "company-created", { name });
    return redirect("/");
  });

  async function freeSlug(name: string): Promise<string> {
    const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "company";
    for (let i = 0; ; i++) {
      const slug = i ? `${base}-${i + 1}` : base;
      if (!(await db.query("SELECT 1 FROM organizations WHERE slug = $1", [slug])).length) return slug;
    }
  }

  // --- People: members and invitations ---
  r.get("/people", guard("admin", async (req, s) => {
    const members = await db.query<{ id: string; email: string; name: string; role: Role; source: string; created_at: string; machines: number }>(
      `SELECT u.id, u.email, u.name, m.role, m.source, m.created_at,
              (SELECT count(*)::int FROM machines x WHERE x.org_id = m.org_id AND x.user_id = u.id AND x.revoked_at IS NULL) AS machines
         FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 ORDER BY m.created_at`,
      [s.org.id],
    );
    const invites = await db.query<{ id: string; email: string; role: Role; created_at: string; expires_at: string }>(
      "SELECT id, email, role, created_at, expires_at FROM invites WHERE org_id = $1 AND accepted_at IS NULL AND expires_at > now() ORDER BY created_at DESC",
      [s.org.id],
    );
    const canSet = (r: Role) => r !== "owner" || s.role === "owner";
    return page(
      layout(
        frame(s, "People", "/people"),
        html`<div class="head"><div><h1>People</h1><p class="lede">Who can use ${s.org.name}'s control centre, and what they can do.</p></div></div>
        ${notice("ok", req.query.get("done"))}${notice("bad", req.query.get("error"))}
        <section><h2>Invite someone</h2>
          <form class="card row" method="post" action="/invites">
            <label style="flex:1 1 280px">Email<input type="email" name="email" required autocomplete="off"></label>
            <label>Role<select name="role">${ROLES.filter(canSet).map((r) => html`<option value="${r}" ${r === "member" ? "selected" : ""}>${ROLE_WORDS[r]}: ${ROLE_HINTS[r]}</option>`)}</select></label>
            <button class="btn go" type="submit">Send invitation</button>
          </form></section>
        ${invites.length
          ? html`<section><h2>Waiting to join</h2><table><thead><tr><th>Email</th><th>Role</th><th>Sent</th><th></th></tr></thead><tbody>
            ${invites.map((i) => html`<tr><td>${i.email}</td><td>${ROLE_WORDS[i.role]}</td><td>${when(i.created_at)}<small>Expires ${when(i.expires_at)}</small></td>
              <td><form class="inline" method="post" action="/invites/${i.id}/cancel"><button class="btn small danger" type="submit">Cancel</button></form></td></tr>`)}
            </tbody></table></section>`
          : ""}
        <section><h2>Members</h2><table><thead><tr><th>Person</th><th>Role</th><th>Machines</th><th>Joined</th></tr></thead><tbody>
          ${members.map((m) => html`<tr>
            <td>${m.name || m.email}<small>${m.email}${m.source === "sso" ? " · joined with company sign-in" : m.source === "scim" ? " · from your directory" : ""}</small></td>
            <td>${m.id === s.user.id || (m.role === "owner" && s.role !== "owner")
              ? html`${ROLE_WORDS[m.role]}`
              : html`<form class="inline" method="post" action="/members/${m.id}/role"><select name="role" aria-label="Role for ${m.email}">${ROLES.filter(canSet).map((r) => html`<option value="${r}" ${r === m.role ? "selected" : ""}>${ROLE_WORDS[r]}</option>`)}</select>
                  <button class="btn small" type="submit">Change</button></form>
                <form class="inline" method="post" action="/members/${m.id}/remove"><button class="btn small danger" type="submit">Remove</button></form>`}</td>
            <td>${m.machines}</td><td>${when(m.created_at)}</td></tr>`)}
        </tbody></table></section>`,
      ),
    );
  }));

  r.post("/invites", guard("admin", async (req, s) => {
    const f = form(req);
    const email = (f.get("email") ?? "").trim().toLowerCase();
    const role = f.get("role") as Role;
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || !ROLES.includes(role)) return redirect("/people?error=" + encodeURIComponent("Enter an email address and a role."));
    if (role === "owner" && s.role !== "owner") return redirect("/people?error=" + encodeURIComponent("Only an owner can invite another owner."));
    const token = randomToken();
    const inviteId = id("inv");
    await db.query("INSERT INTO invites (id, org_id, email, role, token_hash, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6, now() + interval '7 days')", [inviteId, s.org.id, email, role, sha256(token), s.user.id]);
    await audit(s.org.id, s.user.email, "invited", { email, role });
    try {
      await mail({
        to: email,
        subject: `${s.user.name || s.user.email} invited you to ${s.org.name} on Urd`,
        text: `${s.user.name || s.user.email} invited you to join ${s.org.name}'s Urd control centre as ${ROLE_WORDS[role].toLowerCase()}.\n\nUrd checks what AI agents do on your computer and asks before anything risky.\n\nJoin, and install Urd on your machine:\n${cfg.publicUrl}/join/${token}\n\nThis link works once and expires in 7 days. If you weren't expecting it, you can ignore this email.`,
      });
    } catch (e) {
      log(`invite email to ${email} failed: ${(e as Error).message}`);
      return redirect("/people?error=" + encodeURIComponent(`The invitation was saved, but the email couldn't be sent. Send them this link yourself: ${cfg.publicUrl}/join/${token}`));
    }
    return redirect("/people?done=" + encodeURIComponent(`Invitation sent to ${email}.`));
  }));

  r.post("/invites/:id/cancel", guard("admin", async (req, s) => {
    const rows = await db.query<{ email: string }>("DELETE FROM invites WHERE id = $1 AND org_id = $2 AND accepted_at IS NULL RETURNING email", [req.params.id, s.org.id]);
    if (rows[0]) await audit(s.org.id, s.user.email, "invite-cancelled", { email: rows[0].email });
    return redirect("/people");
  }));

  r.post("/members/:id/role", guard("admin", async (req, s) => {
    const role = form(req).get("role") as Role;
    const target = req.params.id!;
    if (!ROLES.includes(role) || target === s.user.id) return redirect("/people");
    const cur = await db.query<{ role: Role }>("SELECT role FROM memberships WHERE org_id = $1 AND user_id = $2", [s.org.id, target]);
    if (!cur[0]) return redirect("/people");
    if ((cur[0].role === "owner" || role === "owner") && s.role !== "owner") return redirect("/people?error=" + encodeURIComponent("Only an owner can make or change an owner."));
    await db.query("UPDATE memberships SET role = $3, source = 'invite' WHERE org_id = $1 AND user_id = $2", [s.org.id, target, role]);
    await audit(s.org.id, s.user.email, "role-changed", { user: target, from: cur[0].role, to: role });
    return redirect("/people?done=" + encodeURIComponent("Role changed."));
  }));

  r.post("/members/:id/remove", guard("admin", async (req, s) => {
    const target = req.params.id!;
    if (target === s.user.id) return redirect("/people");
    const cur = await db.query<{ role: Role; email: string }>("SELECT m.role, u.email FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.user_id = $2", [s.org.id, target]);
    if (!cur[0]) return redirect("/people");
    if (cur[0].role === "owner" && s.role !== "owner") return redirect("/people?error=" + encodeURIComponent("Only an owner can remove an owner."));
    await db.tx(async (t) => {
      await t.query("DELETE FROM memberships WHERE org_id = $1 AND user_id = $2", [s.org.id, target]);
      // Their machines stop being trusted: they can't check in or send records any more.
      await t.query("UPDATE machines SET revoked_at = now() WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL", [s.org.id, target]);
      await t.query("DELETE FROM sessions WHERE user_id = $1 AND org_id = $2", [target, s.org.id]);
      // Removed by hand: the company's directory doesn't bring them back.
      await t.query("UPDATE scim_users SET excluded = true WHERE org_id = $1 AND user_id = $2", [s.org.id, target]);
    });
    await audit(s.org.id, s.user.email, "member-removed", { user: target, email: cur[0].email });
    return redirect("/people?done=" + encodeURIComponent(`Removed ${cur[0].email}, and stopped trusting their machines.`));
  }));

  // --- Joining from an invitation ---
  r.get("/join/:token", async (req) => {
    const s = await session(req);
    if (!s) return redirect(`/signin?next=${encodeURIComponent(req.path)}`);
    const inv = (await db.query<{ id: string; org_id: string; email: string; role: Role; org_name: string; settings: unknown; slug: string }>(
      `SELECT i.id, i.org_id, i.email, i.role, o.name AS org_name, o.settings, o.slug FROM invites i JOIN organizations o ON o.id = i.org_id
        WHERE i.token_hash = $1 AND i.accepted_at IS NULL AND i.expires_at > now()`,
      [sha256(req.params.token!)],
    ))[0];
    if (!inv) return page(layout(frame(s, "Invitation"), html`<h1>This invitation can't be used</h1><p class="lede">It was already used, cancelled, or it expired. Ask whoever invited you for a new one.</p>`), 410);
    // The invitation is for one address: if the sign-in vouches for an address, it has to be that one.
    const who = s.signin;
    const org = orgOf({ id: inv.org_id, name: inv.org_name, slug: inv.slug, settings: inv.settings });
    const vouched = who ? trustedEmail(who, org) : null;
    if (vouched && vouched !== inv.email.toLowerCase()) {
      return page(layout(frame(s, "Invitation"), html`<h1>This invitation is for someone else</h1><p class="lede">It was sent to ${inv.email}, but you're signed in as ${vouched}. Sign out, then open the link again and sign in with ${inv.email}.</p>`), 403);
    }
    await db.tx(async (t) => {
      await t.query("UPDATE invites SET accepted_at = now(), accepted_by = $2 WHERE id = $1", [inv.id, s.user.id]);
      await t.query("INSERT INTO memberships (org_id, user_id, role, source) VALUES ($1, $2, $3, 'invite') ON CONFLICT (org_id, user_id) DO NOTHING", [inv.org_id, s.user.id, inv.role]);
      await t.query("UPDATE sessions SET org_id = $2 WHERE id_hash = $1", [s.idHash, inv.org_id]);
    });
    await audit(inv.org_id, s.user.email, "joined", { invite: inv.id, role: inv.role, verifiedBy: vouched ? "sign-in" : "invitation link" });
    return redirect("/install?welcome=1");
  });

  // --- Enrolling with a company account, no invitation ---
  r.get("/enroll/:slug", async (req) => {
    const s = await session(req);
    if (!s) return redirect(`/signin?next=${encodeURIComponent(req.path)}`);
    const row = (await db.query<{ id: string; name: string; slug: string; settings: unknown }>("SELECT id, name, slug, settings FROM organizations WHERE slug = $1", [req.params.slug]))[0];
    const org = row ? orgOf(row) : null;
    if (!org || !org.settings.selfEnroll) return page(layout(frame(s, "Enrol"), html`<h1>This company doesn't take enrolment here</h1><p class="lede">Ask your admin for an invitation instead.</p>`), 404);
    const who = s.signin;
    if (!who) return redirect(`/signin?next=${encodeURIComponent(req.path)}`);
    const ok =
      (who.provider === "google" && !!who.workspaceDomain && org.settings.domains.includes(who.workspaceDomain.toLowerCase())) ||
      (who.provider === "microsoft" && !!org.settings.entraTenant && who.tenant === org.settings.entraTenant);
    if (!ok) {
      return page(layout(frame(s, "Enrol"), html`<h1>Use your ${org.name} account</h1><p class="lede">You signed in with ${who.email}, which isn't one of ${org.name}'s company accounts. Sign out, and sign in with your work account.</p>`), 403);
    }
    const role = (who.provider === "microsoft" ? roleFromGroups(org.settings, who.groups) : null) ?? "member";
    await db.query("INSERT INTO memberships (org_id, user_id, role, source) VALUES ($1, $2, $3, 'sso') ON CONFLICT (org_id, user_id) DO NOTHING", [org.id, s.user.id, role]);
    await db.query("UPDATE sessions SET org_id = $2 WHERE id_hash = $1", [s.idHash, org.id]);
    await audit(org.id, s.user.email, "enrolled-with-company-account", { provider: who.provider, role });
    return redirect("/install?welcome=1");
  });

  // --- Installing Urd on a machine ---
  r.get("/install", guard("member", async (req, s) => {
    return page(
      layout(
        frame(s, "Add a machine"),
        html`<div class="head"><div><h1>Add a machine</h1><p class="lede">Install Urd on your computer and join it to ${s.org.name}. Do this on each computer you use AI agents on.</p></div></div>
        ${req.query.get("welcome") ? notice("ok", `Welcome to ${s.org.name}.`) : ""}
        <ol class="steps card">
          <li><b>Install Urd.</b> On a Mac with Homebrew: <pre class="cmd">brew install TobiZtark/urd/urd</pre> Or follow the steps for your system in Urd's README.</li>
          <li><b>Join this company.</b> Get a one-time command for this machine. It works once, for 24 hours.
            <form method="post" action="/install/token" style="margin-top:10px"><button class="btn go" type="submit">Get the command</button></form></li>
        </ol>
        ${atLeast(s.role, "admin") ? await cloudSection(s) : ""}`,
      ),
    );
  }));

  /** Cloud machines and servers: one token for many machines, for images, startup scripts and autoscaling. */
  const cloudSection = async (s: Session & { org: Org; role: Role }) => {
    const tokens = await db.query<{ id: string; label: string | null; uses_left: number; expires_at: string; created_at: string; email: string; machines: number }>(
      `SELECT t.id, t.label, t.uses_left, t.expires_at, t.created_at, u.email,
              (SELECT count(*)::int FROM machines m WHERE m.org_id = t.org_id AND m.kind = 'cloud' AND m.label IS NOT DISTINCT FROM t.label) AS machines
         FROM enroll_tokens t JOIN users u ON u.id = t.user_id
        WHERE t.org_id = $1 AND t.uses_left IS NOT NULL AND t.revoked_at IS NULL AND t.expires_at > now() ORDER BY t.created_at DESC`,
      [s.org.id],
    );
    return html`<div class="card stack" style="margin-top:24px">
      <h2>Cloud machines and servers</h2>
      <p>For virtual machines on AWS, Google Cloud or Azure, and other servers where agents run. One token joins many machines, so it can go in a machine image or a startup script. Machines it joins are listed under your name, as cloud machines. Cloud machines that go quiet aren't reported, because they come and go with scaling.</p>
      <form class="row" method="post" action="/install/cloud-token">
        <label style="flex:2 1 200px">Name<span class="hint">For example: build servers.</span><input type="text" name="label" maxlength="60" required></label>
        <label>Machines<span class="hint">At most.</span><input type="text" name="uses" value="25" inputmode="numeric" pattern="[0-9]+"></label>
        <label>Days<span class="hint">Then it stops working.</span><input type="text" name="days" value="30" inputmode="numeric" pattern="[0-9]+"></label>
        <button class="btn go" type="submit">Make a token</button>
      </form>
      ${tokens.length
        ? html`<table><thead><tr><th>Token</th><th>Machines left</th><th>Works until</th><th></th></tr></thead><tbody>
          ${tokens.map((t) => html`<tr><td>${t.label ?? "Unnamed"}<small>by ${t.email}, ${when(t.created_at)}</small></td><td>${String(t.uses_left)}<small>${t.machines} joined</small></td><td>${new Date(t.expires_at).toISOString().slice(0, 10)}</td>
            <td><form method="post" action="/install/cloud-token/${t.id}/revoke"><button class="btn" type="submit">Revoke</button></form></td></tr>`)}
          </tbody></table>`
        : ""}
    </div>`;
  };

  r.post("/install/cloud-token", guard("admin", async (req, s) => {
    const f = form(req);
    const label = (f.get("label") ?? "").trim().slice(0, 60);
    const uses = Number(f.get("uses"));
    const days = Number(f.get("days"));
    if (!label) return redirect("/install");
    if (!Number.isInteger(uses) || uses < 1 || uses > 1000 || !Number.isInteger(days) || days < 1 || days > 90) {
      return page(layout(frame(s, "Add a machine"), html`<h1>Check the numbers</h1><p class="lede">A token can join 1 to 1,000 machines and work for 1 to 90 days. <a href="/install">Back</a></p>`), 400);
    }
    const token = `urd_enroll_${randomToken()}`;
    const tid = `etk_${crypto.randomBytes(8).toString("base64url")}`;
    await db.query(
      "INSERT INTO enroll_tokens (token_hash, org_id, user_id, expires_at, uses_left, label, id) VALUES ($1, $2, $3, now() + ($4 || ' days')::interval, $5, $6, $7)",
      [sha256(token), s.org.id, s.user.id, String(days), uses, label, tid],
    );
    await audit(s.org.id, s.user.email, "cloud-token-made", { label, machines: uses, days });
    const install = `sudo urd install --user AGENT_USER --enroll ${cfg.publicUrl} ${token}`;
    return page(
      layout(
        frame(s, "Add a machine"),
        html`<div class="head"><div><h1>Cloud token: ${label}</h1><p class="lede">It joins up to ${String(uses)} machine${uses === 1 ? "" : "s"} to ${s.org.name} within ${String(days)} day${days === 1 ? "" : "s"}. Keep it like a password: anyone with it can add a machine. It won't be shown again.</p></div></div>
        <div class="card stack">
          <h2>On a Linux machine with Urd installed</h2>
          <p>Replace AGENT_USER with the account your agents run as (ubuntu, ec2-user, azureuser…). Not root: an agent running as root could switch Urd off.</p>
          <pre class="cmd">${install}</pre>
          <h2>In a startup script (cloud-init, user data)</h2>
          <pre class="cmd">#!/bin/bash
set -e
curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
apt-get install -y nodejs
npm install -g @urd/urd
urd install --user ubuntu --enroll ${cfg.publicUrl} ${token}</pre>
          <p class="hint">Startup scripts run as root, so there's no sudo. Store the token in your cloud's secret store (AWS Secrets Manager, Google Secret Manager, Azure Key Vault) and read it in the script, rather than writing it into the script.</p>
        </div>
        <p class="lede" style="margin-top:16px"><a href="/install">Back</a></p>`,
      ),
    );
  }));

  r.post("/install/cloud-token/:id/revoke", guard("admin", async (req, s) => {
    const done = await db.query<{ label: string }>("UPDATE enroll_tokens SET revoked_at = now() WHERE id = $1 AND org_id = $2 AND revoked_at IS NULL RETURNING label", [req.params.id, s.org.id]);
    if (done[0]) await audit(s.org.id, s.user.email, "cloud-token-revoked", { label: done[0].label });
    return redirect("/install");
  }));

  r.post("/install/token", guard("member", async (_req, s) => {
    const token = `urd_enroll_${randomToken()}`;
    await db.query("INSERT INTO enroll_tokens (token_hash, org_id, user_id, expires_at) VALUES ($1, $2, $3, now() + interval '24 hours')", [sha256(token), s.org.id, s.user.id]);
    await audit(s.org.id, s.user.email, "enrol-command-made");
    return page(
      layout(
        frame(s, "Add a machine"),
        html`<div class="head"><div><h1>Run this on the machine</h1><p class="lede">It joins the machine to ${s.org.name} as yours. It works once, within 24 hours, and won't be shown again.</p></div></div>
        <pre class="cmd">sudo urd enroll ${cfg.publicUrl} ${token}</pre>
        <p class="lede">Then the machine appears under <a href="/machines">Machines</a> within a minute.</p>`,
      ),
    );
  }));

  // --- Machines ---
  r.get("/machines", guard("member", async (req, s) => {
    const mine = s.role === "member";
    const rows = await db.query<{ id: string; hostname: string; os: string; urd_version: string; last_seen: string | null; enrolled_at: string; revoked_at: string | null; status: Record<string, unknown>; email: string | null; record_acked: string; record_problem: string | null; kind: string; label: string | null }>(
      `SELECT m.id, m.hostname, m.os, m.urd_version, m.last_seen, m.enrolled_at, m.revoked_at, m.status, u.email, m.record_acked, m.record_problem, m.kind, m.label
         FROM machines m LEFT JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 ${mine ? "AND m.user_id = $2" : ""}
        ORDER BY m.revoked_at IS NOT NULL, m.last_seen DESC NULLS LAST`,
      mine ? [s.org.id, s.user.id] : [s.org.id],
    );
    const policyVersion = (await latestPolicy(db, s.org.id))?.version ?? 0;
    const health = (m: (typeof rows)[number]) => {
      if (m.revoked_at) return html`<span class="pill off">Removed</span>`;
      if (!m.last_seen) return html`<span class="pill warn">Not checked in yet</span>`;
      const quiet = Date.now() - new Date(m.last_seen).getTime() > 15 * 60_000;
      if (quiet) return m.kind === "cloud" ? html`<span class="pill off">Not running</span>` : html`<span class="pill warn">Quiet</span>`;
      if (m.status.daemon === false) return html`<span class="pill bad">Urd stopped</span>`;
      return html`<span class="pill ok">Fine</span>`;
    };
    return page(
      layout(
        frame(s, "Machines", "/machines"),
        html`<div class="head"><div><h1>Machines</h1><p class="lede">${mine ? "Your machines running Urd." : `Every machine running Urd in ${s.org.name}.`}</p></div><a class="btn go" href="/install">Add a machine</a></div>
        ${notice("ok", req.query.get("done"))}
        <table><thead><tr><th>Machine</th><th>Health</th><th>Last seen</th><th>Urd</th>${mine ? "" : html`<th>Person</th>`}<th></th></tr></thead><tbody>
          ${rows.length
            ? rows.map((m) => html`<tr>
              <td>${m.hostname}<small>${m.os}</small></td>
              <td>${health(m)}${statusLine(m.status)}${recordLine(m)}${policyLine(m.status, policyVersion)}${m.kind === "cloud" ? html`<small>Cloud machine${m.label ? `: ${m.label}` : ""}</small>` : ""}</td>
              <td>${when(m.last_seen)}</td>
              <td>${m.urd_version || "?"}</td>
              ${mine ? "" : html`<td>${m.email ?? "?"}</td>`}
              <td>${!m.revoked_at && atLeast(s.role, "admin") ? html`<form class="inline" method="post" action="/machines/${m.id}/revoke"><button class="btn small danger" type="submit">Remove</button></form>` : ""}</td></tr>`)
            : html`<tr><td colspan="6" class="empty">No machines yet. <a href="/install">Add the first one</a>.</td></tr>`}
        </tbody></table>`,
      ),
    );
  }));

  r.post("/machines/:id/revoke", guard("admin", async (req, s) => {
    const rows = await db.query<{ hostname: string }>("UPDATE machines SET revoked_at = now() WHERE id = $1 AND org_id = $2 AND revoked_at IS NULL RETURNING hostname", [req.params.id, s.org.id]);
    if (rows[0]) await audit(s.org.id, s.user.email, "machine-removed", { machine: req.params.id, hostname: rows[0].hostname });
    return redirect("/machines?done=" + encodeURIComponent(rows[0] ? `Removed ${rows[0].hostname}. It can't check in or send records any more.` : "Already removed."));
  }));

  // --- Settings: enrolment and Entra ---
  const settingsPage = async (s: Session & { org: Org; role: Role }, o: { done?: string | null; error?: string | null; scimToken?: string } = {}) => {
    const st = s.org.settings;
    const token = (await db.query<{ created_by: string; created_at: string; last_used_at: string | null }>("SELECT created_by, created_at, last_used_at FROM scim_tokens WHERE org_id = $1", [s.org.id]))[0];
    const synced = (await db.query<{ people: number; active: number; joined: number; groups: number }>(
      `SELECT (SELECT count(*)::int FROM scim_users WHERE org_id = $1) AS people, (SELECT count(*)::int FROM scim_users WHERE org_id = $1 AND active) AS active,
              (SELECT count(*)::int FROM scim_users WHERE org_id = $1 AND user_id IS NOT NULL AND active) AS joined, (SELECT count(*)::int FROM scim_groups WHERE org_id = $1) AS groups`,
      [s.org.id],
    ))[0]!;
    const alertChannels = await channels(db, s.org.id);
    return page(
      layout(
        frame(s, "Settings", "/settings"),
        html`<div class="head"><div><h1>Settings</h1><p class="lede">How people join ${s.org.name} and install Urd.</p></div></div>
        ${notice("ok", o.done)}${notice("bad", o.error)}
        <div class="card stack" style="margin-bottom:20px">
          <h2>Alerts in Slack or Teams</h2>
          <p>Approval requests, and machines that stop being protected, are posted to a channel as well as emailed. Agents only wait a few minutes for an approval, so a channel your approvers watch makes a real difference.</p>
          ${(["slack", "teams"] as ChannelKind[]).map((k) => {
            const ch = alertChannels.find((c) => c.kind === k);
            return html`<form class="stack" method="post" action="/settings/alerts/${k}" style="border-top:1px solid var(--line);padding-top:14px">
              <label>${CHANNEL_NAMES[k]} webhook${ch
                ? html`<span class="hint">Set by ${ch.added_by} ${when(ch.added_at)}.${ch.last_error ? html` <strong style="color:var(--stop)">Last post failed: ${ch.last_error}</strong>` : ""} Paste a new address to replace it.</span>`
                : html`<span class="hint">${k === "slack" ? "In Slack: Apps → Incoming WebHooks → Add to a channel, then copy the Webhook URL." : "In Teams: the channel's … → Workflows → \"Post to a channel when a webhook request is received\", then copy the address it gives."}</span>`}
                <input type="text" name="url" autocomplete="off" placeholder="https://…"></label>
              <div class="row"><button class="btn go" type="submit" name="do" value="save">Save</button>${ch ? html`<button class="btn" type="submit" name="do" value="test">Send a test</button><button class="btn" type="submit" name="do" value="remove">Remove</button>` : ""}</div>
            </form>`;
          })}
        </div>
        <div class="card stack" style="margin-bottom:20px">
          <h2>Directory sync (SCIM)</h2>
          <p>Your company's directory adds people here, sets their role from their groups, and takes their access away when they leave. It works with Microsoft Entra ID, Okta, OneLogin and JumpCloud. People still sign in with Google or Microsoft.</p>
          ${o.scimToken
            ? html`<div class="notice ok stack"><strong>Copy this token now. It won't be shown again.</strong>
                <pre class="cmd">${o.scimToken}</pre>
                <p>In Entra: Enterprise applications → New application → Create your own → Provisioning → Automatic. Tenant URL: <strong>${cfg.publicUrl}/scim/v2</strong>, Secret token: the token above.</p></div>`
            : ""}
          ${token
            ? html`<p>Turned on by ${token.created_by} ${when(token.created_at)}. ${token.last_used_at ? `Last sync ${when(token.last_used_at)}.` : "No sync yet."}</p>
              <p>${synced.active} active ${synced.active === 1 ? "person" : "people"} in the directory (${synced.joined} signed in so far), ${synced.groups} group${synced.groups === 1 ? "" : "s"}.</p>`
            : html`<p>Off. Address for your directory: <strong>${cfg.publicUrl}/scim/v2</strong></p>`}
          <p class="hint">Roles come from the "Roles from groups" list below, by group ID or group name. A role you change by hand on the People page stays as you set it. Someone you remove by hand isn't added back by the directory. The directory never changes or removes owners.</p>
          <div class="row">
            <form method="post" action="/settings/scim-token"><button class="btn ${token ? "" : "go"}" type="submit">${token ? "Make a new token" : "Turn on and make a token"}</button></form>
            ${token ? html`<form method="post" action="/settings/scim-off"><button class="btn" type="submit">Turn off</button></form>` : ""}
          </div>
        </div>
        <form class="stack" method="post" action="/settings">
          <div class="card stack">
            <h2>Enrolment with company accounts</h2>
            <label class="check"><input type="checkbox" name="selfEnroll" ${st.selfEnroll ? "checked" : ""}> <span>Let people join with their company Google or Microsoft account, without an invitation<span class="hint">They join as members, or with the role their Microsoft groups give them below.</span></span></label>
            <p>Enrolment link to share: <a href="/enroll/${s.org.slug}">${cfg.publicUrl}/enroll/${s.org.slug}</a></p>
            <label>Google Workspace domains<span class="hint">Accounts in these domains may join, for example example.com. One per line.</span>
              <textarea name="domains" rows="3">${st.domains.join("\n")}</textarea></label>
          </div>
          <div class="card stack">
            <h2>Microsoft Entra ID (Active Directory)</h2>
            <label>Your company's tenant ID<span class="hint">In the Entra admin centre, under Overview. Only accounts from this tenant may join with Microsoft.</span>
              <input type="text" name="entraTenant" value="${st.entraTenant ?? ""}" pattern="[0-9a-fA-F-]{36}" placeholder="00000000-0000-0000-0000-000000000000"></label>
            <label>Roles from groups<span class="hint">One per line: a group, then the role. For example: 3f2a…c9 approver. For Microsoft sign-in, use the group's object ID and include groups in sign-in tokens (Token configuration → Add groups claim). For directory sync, the group's ID or its name works.</span>
              <textarea name="groupRoles" rows="4">${st.groupRoles.map((g) => `${g.group} ${g.role}`).join("\n")}</textarea></label>
          </div>
          <button class="btn go" type="submit">Save</button>
        </form>`,
      ),
    );
  };
  r.get("/settings", guard("admin", async (req, s) => settingsPage(s, { done: req.query.get("done"), error: req.query.get("error") })));

  r.post("/settings/scim-token", guard("admin", async (_req, s) => {
    const had = (await db.query("SELECT 1 FROM scim_tokens WHERE org_id = $1", [s.org.id])).length > 0;
    const token = await newScimToken(db, s.org.id, s.user.email);
    await audit(s.org.id, s.user.email, had ? "directory-token-replaced" : "directory-sync-on");
    return settingsPage(s, { scimToken: token, done: had ? "New token made. The old one stopped working; put this one in your directory." : null });
  }));

  r.post("/settings/alerts/:kind", guard("admin", async (req, s) => {
    const kind = req.params.kind as ChannelKind;
    if (kind !== "slack" && kind !== "teams") return redirect("/settings");
    const f = form(req);
    const name = CHANNEL_NAMES[kind];
    const back = (k: "done" | "error", t: string) => redirect(`/settings?${k}=${encodeURIComponent(t)}`);
    if (f.get("do") === "remove") {
      await db.query("DELETE FROM alert_channels WHERE org_id = $1 AND kind = $2", [s.org.id, kind]);
      await audit(s.org.id, s.user.email, "alerts-removed", { channel: kind });
      return back("done", `${name} alerts are off.`);
    }
    if (f.get("do") === "test") {
      const [r] = await postAlert(db, cfg, s.org.id, { title: "Test from Urd", lines: [`${s.user.email} sent this from ${s.org.name}'s control centre. Approval requests will look like this.`], link: { label: "Open the control centre", url: cfg.publicUrl } }, log, kind);
      return r?.error ? back("error", `The test didn't arrive: ${r.error}`) : back("done", `Test sent to ${name}. Check the channel.`);
    }
    const url = (f.get("url") ?? "").trim();
    const why = checkWebhook(kind, url, cfg.localWebhooksForTests);
    if (why) return back("error", why);
    await setChannel(db, cfg, s.org.id, kind, url, s.user.email);
    await audit(s.org.id, s.user.email, "alerts-set", { channel: kind });
    return back("done", `${name} alerts are on. Send a test to check.`);
  }));

  r.post("/settings/scim-off", guard("admin", async (_req, s) => {
    await db.query("DELETE FROM scim_tokens WHERE org_id = $1", [s.org.id]);
    await audit(s.org.id, s.user.email, "directory-sync-off");
    return redirect("/settings?done=" + encodeURIComponent("Directory sync is off. People already here keep their access."));
  }));

  r.post("/settings", guard("admin", async (req, s) => {
    const f = form(req);
    const domains = (f.get("domains") ?? "").split(/[\s,]+/).map((d) => d.trim().toLowerCase()).filter(Boolean);
    if (domains.some((d) => !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(d))) return redirect("/settings?error=" + encodeURIComponent("Domains look like example.com: no @, no https://."));
    const tenant = (f.get("entraTenant") ?? "").trim().toLowerCase() || null;
    if (tenant && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(tenant)) return redirect("/settings?error=" + encodeURIComponent("The tenant ID is 36 characters, like 00000000-0000-0000-0000-000000000000."));
    const groupRoles: OrgSettings["groupRoles"] = [];
    for (const line of (f.get("groupRoles") ?? "").split("\n").map((l) => l.trim()).filter(Boolean)) {
      // The role is the last word, so a group name can have spaces: "Urd Approvers approver".
      const cut = line.search(/\s+\S+$/);
      const group = cut > 0 ? line.slice(0, cut).trim() : "";
      const role = cut > 0 ? line.slice(cut).trim() : "";
      if (!group || !role || !ROLES.includes(role as Role) || role === "owner") return redirect("/settings?error=" + encodeURIComponent(`"${line}": write a group ID or name, a space, then admin, approver, viewer or member.`));
      groupRoles.push({ group, role: role as Role });
    }
    const settings: OrgSettings = { domains, entraTenant: tenant, selfEnroll: f.get("selfEnroll") === "on", groupRoles };
    await db.query("UPDATE organizations SET settings = $2 WHERE id = $1", [s.org.id, JSON.stringify(settings)]);
    await audit(s.org.id, s.user.email, "settings-changed", settings as unknown as Record<string, unknown>);
    return redirect("/settings?done=Saved.");
  }));

  // --- Activity log ---
  r.get("/audit", guard("admin", async (_req, s) => {
    const rows = await db.query<{ at: string; actor: string; action: string; detail: Record<string, unknown> }>("SELECT at, actor, action, detail FROM audit WHERE org_id = $1 ORDER BY id DESC LIMIT 200", [s.org.id]);
    return page(
      layout(
        frame(s, "Activity", "/audit"),
        html`<div class="head"><div><h1>Activity</h1><p class="lede">Every change made in ${s.org.name}'s control centre, newest first.</p></div></div>
        <table><thead><tr><th>When</th><th>Who</th><th>What</th></tr></thead><tbody>
        ${rows.map((a) => html`<tr><td>${when(a.at)}<small>${new Date(a.at).toISOString()}</small></td><td>${a.actor}</td><td>${a.action.replace(/-/g, " ")}<small>${Object.entries(a.detail).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" · ")}</small></td></tr>`)}
        </tbody></table>`,
      ),
    );
  }));

  // --- The central record: search across every machine ---
  /** The filters on the record page, as SQL. Members only ever see their own machines. */
  const recordQuery = (q: URLSearchParams, s: Session & { org: Org; role: Role }) => {
    const where = ["e.org_id = $1"];
    const args: unknown[] = [s.org.id];
    const add = (sql: string, v: unknown) => (args.push(v), where.push(sql.replace("?", `$${args.length}`)));
    if (s.role === "member") add("m.user_id = ?", s.user.id);
    const text = (q.get("q") ?? "").trim().slice(0, 200);
    if (text) add("e.tsv @@ plainto_tsquery('simple', ?)", text);
    if (q.get("machine")) add("e.machine_id = ?", q.get("machine"));
    if (q.get("agent")) add("e.agent = ?", q.get("agent"));
    const result = q.get("result");
    if (result === "blocked") where.push("e.decision = 'deny'");
    else if (result === "asked") where.push("e.decision = 'ask'");
    if (q.get("since")) {
      const d = { day: "1 day", week: "7 days", month: "30 days" }[q.get("since")!];
      if (d) where.push(`e.ts > now() - interval '${d}'`);
    }
    return { where: where.join(" AND "), args };
  };
  const RESULT: Record<string, string> = { deny: "Blocked", ask: "Asked", pass: "Allowed", allow: "Allowed", recorded: "Noted", ran: "Ran" };
  const whatOf = (input: string) => {
    try {
      const i = JSON.parse(input) as Record<string, unknown>;
      return String(i.command ?? i.file_path ?? i.notebook_path ?? i.path ?? i.url ?? "");
    } catch {
      return "";
    }
  };

  r.get("/record", guard("member", async (req, s) => {
    const { where, args } = recordQuery(req.query, s);
    const before = Number(req.query.get("before") ?? 0);
    const rows = await db.query<{ machine_id: string; hostname: string; email: string | null; seq: string; ts: string; agent: string; cwd: string | null; tool: string; input: string; tier: string; decision: string; summary: string }>(
      `SELECT e.machine_id, m.hostname, u.email, e.seq, e.ts, e.agent, e.cwd, e.tool, e.input, e.tier, e.decision, e.summary
         FROM record_entries e JOIN machines m ON m.id = e.machine_id LEFT JOIN users u ON u.id = m.user_id
        WHERE ${where} ${before ? `AND e.ts < to_timestamp($${args.length + 1} / 1000.0)` : ""}
        ORDER BY e.ts DESC LIMIT 100`,
      before ? [...args, before] : args,
    );
    const machines = await db.query<{ id: string; hostname: string }>(`SELECT id, hostname FROM machines WHERE org_id = $1 ${s.role === "member" ? "AND user_id = $2" : ""} ORDER BY hostname`, s.role === "member" ? [s.org.id, s.user.id] : [s.org.id]);
    const agents = await db.query<{ agent: string }>("SELECT DISTINCT agent FROM record_entries WHERE org_id = $1 ORDER BY agent LIMIT 50", [s.org.id]);
    const keep = new URLSearchParams(req.query);
    keep.delete("before");
    const older = rows.length === 100 ? `/record?${new URLSearchParams({ ...Object.fromEntries(keep), before: String(Date.parse(rows[rows.length - 1]!.ts)) })}` : null;
    const sel = (name: string, v: string) => (req.query.get(name) === v ? html`selected` : "");
    return page(
      layout(
        frame(s, "Record", "/record"),
        html`<div class="head"><div><h1>Record</h1><p class="lede">What agents did on ${s.role === "member" ? "your machines" : `${s.org.name}'s machines`}, as each machine recorded it. Every entry here was checked against its machine's signature.</p></div>
          <a class="btn" href="/record.csv?${keep.toString()}">Download CSV</a></div>
        <form class="card row" method="get" action="/record" role="search">
          <label style="flex:2 1 260px">Search<input type="text" name="q" value="${req.query.get("q") ?? ""}" placeholder="rm, .env, git push, a project…"></label>
          <label>Machine<select name="machine"><option value="">All</option>${machines.map((m) => html`<option value="${m.id}" ${sel("machine", m.id)}>${m.hostname}</option>`)}</select></label>
          <label>Agent<select name="agent"><option value="">All</option>${agents.map((a) => html`<option ${sel("agent", a.agent)}>${a.agent}</option>`)}</select></label>
          <label>Result<select name="result"><option value="">All</option><option value="blocked" ${sel("result", "blocked")}>Blocked</option><option value="asked" ${sel("result", "asked")}>Asked</option></select></label>
          <label>When<select name="since"><option value="">Any time</option><option value="day" ${sel("since", "day")}>Last day</option><option value="week" ${sel("since", "week")}>Last 7 days</option><option value="month" ${sel("since", "month")}>Last 30 days</option></select></label>
          <button class="btn go" type="submit">Search</button>
        </form>
        <table style="margin-top:20px"><thead><tr><th>When</th><th>Machine</th><th>Agent</th><th>What happened</th><th>Result</th></tr></thead><tbody>
        ${rows.length
          ? rows.map((e) => html`<tr>
              <td>${when(e.ts)}<small>#${e.seq}</small></td>
              <td>${e.hostname}<small>${e.email ?? ""}</small></td>
              <td>${e.agent}<small>${e.cwd ? e.cwd.split("/").pop() : ""}</small></td>
              <td>${e.summary}<small>${whatOf(e.input).slice(0, 200)}</small></td>
              <td>${html`<span class="pill ${e.decision === "deny" ? "bad" : e.decision === "ask" ? "warn" : "off"}">${RESULT[e.decision] ?? e.decision}</span>`}</td></tr>`)
          : html`<tr><td colspan="5" class="empty">Nothing matches. Machines send their record within a minute of each action.</td></tr>`}
        </tbody></table>
        ${older ? html`<p style="margin-top:16px"><a class="btn" href="${older}">Older</a></p>` : ""}`,
      ),
    );
  }));

  r.get("/record.csv", guard("member", async (req, s) => {
    const { where, args } = recordQuery(req.query, s);
    const rows = await db.query<Record<string, unknown>>(
      `SELECT e.ts, m.hostname, u.email, e.seq, e.agent, e.session_id, e.cwd, e.tool, e.input, e.tier, e.decision, e.rules, e.summary, e.hash
         FROM record_entries e JOIN machines m ON m.id = e.machine_id LEFT JOIN users u ON u.id = m.user_id WHERE ${where} ORDER BY e.ts DESC LIMIT 10000`,
      args,
    );
    // A cell starting with = + - @ could run as a formula in a spreadsheet: quote it as text.
    const cell = (v: unknown) => {
      const t = v === null || v === undefined ? "" : v instanceof Date ? v.toISOString() : String(v);
      const safe = /^[=+\-@\t\r]/.test(t) ? "'" + t : t;
      return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
    };
    const head = ["Time", "Machine", "Person", "Entry", "Agent", "Session", "Folder", "Tool", "What", "Risk", "Result", "Rules", "Summary", "Fingerprint"];
    const lines = [head.join(","), ...rows.map((e) => [e.ts, e.hostname, e.email, e.seq, e.agent, e.session_id, e.cwd, e.tool, whatOf(String(e.input)), e.tier, RESULT[String(e.decision)] ?? e.decision, e.rules, e.summary, e.hash].map(cell).join(","))];
    await audit(s.org.id, s.user.email, "record-exported", { rows: rows.length, filters: Object.fromEntries(req.query) });
    return { status: 200, headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": `attachment; filename="urd-record-${new Date().toISOString().slice(0, 10)}.csv"`, "cache-control": "no-store" }, body: lines.join("\r\n") + "\r\n" };
  }));

  // --- Company policy: minimums every joined machine applies ---
  const policyPage = async (s: Session & { org: Org; role: Role }, opts: { yaml?: string; note?: string; result?: { errors: string[]; notes: string[] }; done?: string | null; error?: string | null } = {}) => {
    const latest = await latestPolicy(db, s.org.id);
    const history = await db.query<PolicyVersion>("SELECT version, yaml, note, published_by, published_at FROM company_policies WHERE org_id = $1 ORDER BY version DESC LIMIT 50", [s.org.id]);
    const canEdit = s.role === "owner" || s.role === "admin";
    const seesFleet = s.role !== "member";
    const machines = seesFleet && latest
      ? await db.query<{ hostname: string; status: Record<string, unknown> }>("SELECT hostname, status FROM machines WHERE org_id = $1 AND revoked_at IS NULL ORDER BY hostname", [s.org.id])
      : [];
    const states = machines.map((m) => ({ hostname: m.hostname, state: policyState(m.status ?? {}, latest!.version)! }));
    const applied = states.filter((x) => x.state.ok).length;
    const behind = states.filter((x) => !x.state.ok);
    const result = opts.result;
    return page(
      layout(
        frame(s, "Company policy", "/policy"),
        html`<div class="head"><div><h1>Company policy</h1><p class="lede">Rules every machine in ${s.org.name} applies on top of its own policy. A machine's own policy can add to them or be stricter. It can't loosen them.</p></div></div>
        ${notice("ok", opts.done ?? null)}${notice("bad", opts.error ?? null)}
        ${latest
          ? html`<div class="card stack"><h2>Version ${latest.version}</h2>
              <p>Published ${when(latest.published_at)} by ${latest.published_by}${latest.note ? html`: ${latest.note}` : ""}.</p>
              ${seesFleet
                ? html`<p>${applied} of ${states.length} machine${states.length === 1 ? "" : "s"} ${applied === 1 ? "has" : "have"} applied it.</p>
                  ${behind.length ? html`<ul class="plain">${behind.map((b) => html`<li><strong>${b.hostname}</strong>: ${b.state.text}</li>`)}</ul>` : ""}`
                : ""}</div>`
          : html`<div class="card"><p>No company policy yet. Until you publish one, each machine uses only its own policy.</p></div>`}
        ${canEdit
          ? html`<form class="card stack" method="post" action="/policy/publish" style="margin-top:20px">
              <h2>${latest ? "Change the policy" : "Write the first policy"}</h2>
              <p class="hint">Machines check that the company signed it, then apply it at their next check-in, within a minute or two.</p>
              ${result && result.errors.length ? html`<div class="notice bad"><strong>Fix these before publishing:</strong><ul class="plain">${result.errors.map((e) => html`<li>${e}</li>`)}</ul></div>` : ""}
              ${result && !result.errors.length ? html`<div class="notice ok">This policy reads correctly.</div>` : ""}
              ${result && result.notes.length ? html`<div class="notice"><ul class="plain">${result.notes.map((e) => html`<li>${e}</li>`)}</ul></div>` : ""}
              <label>Policy<textarea name="yaml" rows="24" spellcheck="false">${opts.yaml ?? latest?.yaml ?? STARTER_POLICY}</textarea></label>
              <label>What changed<span class="hint">Shown in the history and the activity log.</span><input type="text" name="note" maxlength="200" value="${opts.note ?? ""}"></label>
              <div class="row"><button class="btn" type="submit" formaction="/policy/check">Check</button><button class="btn go" type="submit">Publish as version ${(latest?.version ?? 0) + 1}</button></div>
            </form>`
          : latest
            ? html`<div class="card stack" style="margin-top:20px"><h2>The policy</h2><pre class="cmd">${latest.yaml}</pre></div>`
            : ""}
        ${history.length
          ? html`<h2 style="margin-top:28px">History</h2>
            <table><thead><tr><th>Version</th><th>Published</th><th>What changed</th>${canEdit ? html`<th></th>` : ""}</tr></thead><tbody>
            ${history.map((h) => html`<tr><td>${h.version}</td><td>${when(h.published_at)}<small>${h.published_by}</small></td><td>${h.note || "—"}</td>
              ${canEdit ? html`<td>${h.version === latest!.version ? "Current" : html`<form method="post" action="/policy/publish"><input type="hidden" name="yaml" value="${h.yaml}"><input type="hidden" name="note" value="Back to version ${h.version}"><button class="btn" type="submit">Publish again</button></form>`}</td>` : ""}</tr>`)}
            </tbody></table>`
          : ""}`,
      ),
    );
  };

  r.get("/policy", guard("member", async (req, s) => policyPage(s, { done: req.query.get("done"), error: req.query.get("error") })));

  r.post("/policy/check", guard("admin", async (req, s) => {
    const f = form(req);
    const yaml = f.get("yaml") ?? "";
    return policyPage(s, { yaml, note: f.get("note") ?? "", result: checkPolicy(yaml) });
  }));

  r.post("/policy/publish", guard("admin", async (req, s) => {
    const f = form(req);
    const yaml = (f.get("yaml") ?? "").replace(/\r\n/g, "\n");
    const note = (f.get("note") ?? "").trim().slice(0, 200);
    const result = checkPolicy(yaml);
    if (result.errors.length) return policyPage(s, { yaml, note, result });
    const latest = await latestPolicy(db, s.org.id);
    if (latest && latest.yaml === yaml) return policyPage(s, { yaml, note, error: `That's the same as version ${latest.version}, so nothing was published.` });
    let version: number;
    try {
      version = await publishPolicy(db, cfg, s.org.id, yaml, note, s.user.email);
    } catch (e) {
      log(`publishing a company policy: ${(e as Error).message}`);
      return policyPage(s, { yaml, note, error: (e as Error).message });
    }
    await audit(s.org.id, s.user.email, "policy-published", { version, note });
    return redirect(`/policy?done=${encodeURIComponent(`Version ${version} published. Machines apply it at their next check-in.`)}`);
  }));

  // --- Approvals by role ---
  r.get("/approvals", guard("member", async (req, s) => {
    await expireApprovals(db);
    const mine = s.role === "member";
    const canAnswer = atLeast(s.role, "approver");
    const scope = mine ? "AND m.user_id = $2" : "";
    const args = mine ? [s.org.id, s.user.id] : [s.org.id];
    const waiting = await db.query<ApprovalRequest>(`${APPROVAL_SELECT} WHERE a.org_id = $1 AND a.status = 'waiting' ${scope} ORDER BY a.created_at`, args);
    const done = await db.query<ApprovalRequest>(`${APPROVAL_SELECT} WHERE a.org_id = $1 AND a.status <> 'waiting' ${scope} ORDER BY a.created_at DESC LIMIT 50`, args);
    const policyBy = approvalsBy((await latestPolicy(db, s.org.id))?.yaml);
    const left = (t: string) => {
      const sec = Math.max(0, Math.round((new Date(t).getTime() - Date.now()) / 1000));
      return sec >= 90 ? `${Math.round(sec / 60)} min left` : `${sec} s left`;
    };
    const OUTCOME: Record<string, string> = { allow: "Approved", deny: "Denied", expired: "No answer in time" };
    return page(
      layout(
        { ...frame(s, "Approvals", "/approvals"), refresh: waiting.length ? 10 : 30 },
        html`<div class="head"><div><h1>Approvals</h1><p class="lede">${policyBy === "approvers"
          ? `${s.org.name}'s policy sends risky actions here, to its approvers. Nobody can approve their own agent's actions.`
          : `${s.org.name}'s policy lets each person approve their own agents. To send approvals here instead, add "approvals: by: approvers" to the company policy.`}</p></div></div>
        ${notice("ok", req.query.get("done"))}${notice("bad", req.query.get("error"))}
        <h2>Waiting</h2>
        ${waiting.length
          ? waiting.map((a) => {
              const own = a.owner_id === s.user.id;
              return html`<div class="card stack approval">
                <div class="row" style="justify-content:space-between"><strong>${a.request.explain || a.request.what}</strong><span class="pill ${a.request.tier === "critical" ? "bad" : "warn"}">${left(a.expires_at)}</span></div>
                <pre class="cmd">${a.request.what}</pre>
                <p>${a.owner_email ?? "Someone"}'s agent (${a.request.agent}) on ${a.hostname}, in ${a.request.project}. Urd asks because: ${a.request.summary}</p>
                ${canAnswer && !own
                  ? html`<form class="row" method="post" action="/approvals/${a.id}">
                      <label style="flex:1 1 240px">Note<span class="hint">Optional. The agent and the person see it.</span><input type="text" name="note" maxlength="300"></label>
                      <button class="btn" type="submit" name="answer" value="deny">Deny</button>
                      <button class="btn go" type="submit" name="answer" value="allow">Approve</button>
                    </form>`
                  : html`<p class="hint">${own && canAnswer ? "This is your machine, so another approver has to answer it." : "Waiting for an approver."}</p>`}
              </div>`;
            })
          : html`<p class="empty">Nothing waiting. This page refreshes by itself.</p>`}
        ${done.length
          ? html`<h2 style="margin-top:28px">Answered</h2>
            <table><thead><tr><th>Asked</th><th>Action</th><th>Machine</th><th>Answer</th></tr></thead><tbody>
            ${done.map((a) => html`<tr><td>${when(a.created_at)}</td><td>${a.request.explain || a.request.what}<small>${a.request.what}</small></td><td>${a.hostname}<small>${a.owner_email ?? ""}</small></td>
              <td><span class="pill ${a.status === "allow" ? "ok" : a.status === "deny" ? "bad" : "off"}">${OUTCOME[a.status]}</span>${a.answered_by ? html`<small>${a.answered_by}${a.note ? `: ${a.note}` : ""}</small>` : ""}</td></tr>`)}
            </tbody></table>`
          : ""}`,
      ),
    );
  }));

  r.post("/approvals/:id", guard("approver", async (req, s) => {
    const f = form(req);
    const answer = f.get("answer");
    if (answer !== "allow" && answer !== "deny") return redirect("/approvals?error=" + encodeURIComponent("Choose Approve or Deny."));
    const got = await answerApproval(db, cfg, { orgId: s.org.id, id: req.params.id!, userId: s.user.id, email: s.user.email, answer, note: f.get("note") ?? "" });
    if (!got.ok) return redirect("/approvals?error=" + encodeURIComponent(got.why));
    await audit(s.org.id, s.user.email, answer === "allow" ? "approval-allowed" : "approval-denied", { request: req.params.id, note: (f.get("note") ?? "").slice(0, 300) });
    return redirect("/approvals?done=" + encodeURIComponent(answer === "allow" ? "Approved. The agent goes ahead within a few seconds." : "Denied. The agent has been told."));
  }));

  // --- The machines' side ---
  machineApi(r, db, cfg, { audit });
  recordApi(r, db, { audit });
  policyApi(r, db);
  approvalApi(r, db, cfg, { audit, send: mail, log });
  scimApi(r, db, cfg, { audit, settings: directorySettings, log });

  return { router: r };
}

function policyLine(status: Record<string, unknown>, latest: number) {
  const p = policyState(status ?? {}, latest);
  if (!p) return "";
  return html`<small ${p.ok ? "" : html`style="color:var(--wait)"`}>${p.text}</small>`;
}

function recordLine(m: { record_acked: string; record_problem: string | null; status: Record<string, unknown> }) {
  if (m.record_problem) return html`<small style="color:var(--stop)">Record: ${m.record_problem}</small>`;
  const have = Number(m.record_acked);
  const total = typeof m.status.recordSeq === "number" ? m.status.recordSeq : null;
  if (!have) return "";
  return html`<small>Record: ${total && total > have ? `${have} of ${total} entries received` : `${have} entries, all checked`}</small>`;
}

function statusLine(st: Record<string, unknown>) {
  const parts: string[] = [];
  if (typeof st.agents === "number") parts.push(`${st.agents} agent${st.agents === 1 ? "" : "s"} connected`);
  if (typeof st.unchecked === "number" && st.unchecked > 0) parts.push(`${st.unchecked} running without Urd`);
  if (st.frozen === true) parts.push("agents stopped");
  return parts.length ? html`<small>${parts.join(" · ")}</small>` : "";
}
