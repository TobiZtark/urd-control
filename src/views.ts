/** The page frame and small pieces shared by every page. */
import { html, type Html } from "./http.js";

export type Role = "owner" | "admin" | "approver" | "viewer" | "member";
export const ROLES: Role[] = ["owner", "admin", "approver", "viewer", "member"];
export const ROLE_WORDS: Record<Role, string> = {
  owner: "Owner",
  admin: "Admin",
  approver: "Approver",
  viewer: "Viewer",
  member: "Member",
};
export const ROLE_HINTS: Record<Role, string> = {
  owner: "Everything, including closing the company's account",
  admin: "Manages people, machines, policy and settings",
  approver: "Answers agents' requests; sees machines and the record",
  viewer: "Sees machines and the record; changes nothing",
  member: "Installs Urd on their own machines; sees only those",
};

export interface Frame {
  title: string;
  user?: { name: string; email: string } | null;
  org?: { name: string } | null;
  role?: Role | null;
  here?: string;
  csrf?: string;
  /** Reload every this many seconds, for pages that wait on others (no scripts needed). */
  refresh?: number;
}

const NAV: Array<{ path: string; label: string; roles: Role[] }> = [
  { path: "/", label: "Overview", roles: ["owner", "admin", "approver", "viewer", "member"] },
  { path: "/machines", label: "Machines", roles: ["owner", "admin", "approver", "viewer", "member"] },
  { path: "/approvals", label: "Approvals", roles: ["owner", "admin", "approver", "viewer", "member"] },
  { path: "/record", label: "Record", roles: ["owner", "admin", "approver", "viewer", "member"] },
  { path: "/policy", label: "Policy", roles: ["owner", "admin", "approver", "viewer", "member"] },
  { path: "/people", label: "People", roles: ["owner", "admin"] },
  { path: "/settings", label: "Settings", roles: ["owner", "admin"] },
  { path: "/audit", label: "Activity", roles: ["owner", "admin"] },
];

export function layout(f: Frame, body: Html): Html {
  const nav = f.role ? NAV.filter((n) => n.roles.includes(f.role!)) : [];
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${f.title} · Urd</title>
${f.refresh ? html`<meta http-equiv="refresh" content="${String(f.refresh)}">` : ""}
<link rel="stylesheet" href="/app.css">
</head>
<body>
${f.user
  ? html`<header class="bar"><div class="wrap">
      <a class="brand" href="/">Urd${f.org ? html`<small>${f.org.name}</small>` : ""}</a>
      <nav class="nav" aria-label="Sections">${nav.map((n) => html`<a href="${n.path}" ${f.here === n.path ? html`aria-current="page"` : ""}>${n.label}</a>`)}</nav>
      <div class="me"><span>${f.user.name || f.user.email}</span>
        <form method="post" action="/logout"><button class="btn small" type="submit">Sign out</button></form></div>
    </div></header>`
  : ""}
<main><div class="wrap">${body}</div></main>
</body>
</html>`;
}

export const when = (t: string | Date | null | undefined): string => {
  if (!t) return "never";
  const d = typeof t === "string" ? new Date(t) : t;
  const s = (Date.now() - d.getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return d.toLocaleDateString("en-CA", { year: "numeric", month: "short", day: "numeric" });
};

export function notice(kind: "ok" | "bad" | "", text: string | null | undefined): Html {
  return text ? html`<p class="notice ${kind}" role="status">${text}</p>` : html``;
}
