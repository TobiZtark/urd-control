/**
 * Alerts in Slack or Microsoft Teams, through an incoming webhook the company makes. Approvals
 * need someone within minutes, and email is too slow for that.
 *
 * The webhook address works like a password (anyone with it can post), so it's stored encrypted
 * and never shown again. Only Slack's and Microsoft's own webhook hosts are accepted, and
 * redirects aren't followed, so the control centre can't be pointed at anything else.
 */
import type { Config } from "./config.js";
import type { Db } from "./db.js";
import { seal, unseal } from "./companyPolicy.js";

export type ChannelKind = "slack" | "teams";
export const CHANNEL_NAMES: Record<ChannelKind, string> = { slack: "Slack", teams: "Microsoft Teams" };

/** Why an address can't be used, or null if it can. */
export function checkWebhook(kind: ChannelKind, url: string, localForTests = false): string | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return "That isn't a web address.";
  }
  if (localForTests && u.protocol === "http:" && u.hostname === "127.0.0.1") return null;
  if (u.protocol !== "https:" || u.username || u.password || u.port) return "It should start with https:// and have no port or password in it.";
  if (kind === "slack") return u.hostname === "hooks.slack.com" && u.pathname.startsWith("/services/") ? null : "A Slack webhook starts with https://hooks.slack.com/services/. Make one in Slack: Apps → Incoming WebHooks.";
  const ok = /(^|\.)logic\.azure\.com$/.test(u.hostname) || /(^|\.)powerplatform\.com$/.test(u.hostname) || /(^|\.)webhook\.office\.com$/.test(u.hostname);
  return ok ? null : "A Teams webhook comes from a Teams workflow (Workflows → \"Post to a channel when a webhook request is received\") and is on logic.azure.com or powerplatform.com.";
}

export async function setChannel(db: Db, cfg: Config, orgId: string, kind: ChannelKind, url: string, by: string): Promise<void> {
  await db.query(
    "INSERT INTO alert_channels (org_id, kind, url_sealed, added_by) VALUES ($1, $2, $3, $4) ON CONFLICT (org_id, kind) DO UPDATE SET url_sealed = $3, added_by = $4, added_at = now(), last_error = NULL",
    [orgId, kind, seal(cfg, url, `${orgId}:${kind}`), by],
  );
}

export async function channels(db: Db, orgId: string) {
  return db.query<{ kind: ChannelKind; added_by: string; added_at: string; last_error: string | null }>("SELECT kind, added_by, added_at, last_error FROM alert_channels WHERE org_id = $1 ORDER BY kind", [orgId]);
}

export interface Alert {
  title: string;
  lines: string[];
  link: { label: string; url: string };
}

const slackText = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function payload(kind: ChannelKind, a: Alert): unknown {
  if (kind === "slack") {
    return {
      text: a.title,
      blocks: [
        { type: "section", text: { type: "mrkdwn", text: `*${slackText(a.title)}*\n${a.lines.map(slackText).join("\n")}` } },
        { type: "actions", elements: [{ type: "button", text: { type: "plain_text", text: a.link.label }, url: a.link.url, style: "primary" }] },
      ],
    };
  }
  return {
    type: "message",
    attachments: [
      {
        contentType: "application/vnd.microsoft.card.adaptive",
        content: {
          $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
          type: "AdaptiveCard",
          version: "1.4",
          body: [{ type: "TextBlock", text: a.title, weight: "Bolder", wrap: true }, ...a.lines.map((l) => ({ type: "TextBlock", text: l, wrap: true, spacing: "Small" }))],
          actions: [{ type: "Action.OpenUrl", title: a.link.label, url: a.link.url }],
        },
      },
    ],
  };
}

/** Post to every channel the company set up. Failures are noted on the Settings page, never thrown. */
export async function postAlert(db: Db, cfg: Config, orgId: string, a: Alert, log: (s: string) => void = () => {}, only?: ChannelKind): Promise<Array<{ kind: ChannelKind; error: string | null }>> {
  const rows = await db.query<{ kind: ChannelKind; url_sealed: string }>("SELECT kind, url_sealed FROM alert_channels WHERE org_id = $1", [orgId]);
  const results: Array<{ kind: ChannelKind; error: string | null }> = [];
  for (const r of rows) {
    if (only && r.kind !== only) continue;
    let error: string | null = null;
    try {
      const url = unseal(cfg, r.url_sealed, `${orgId}:${r.kind}`);
      if (checkWebhook(r.kind, url, cfg.localWebhooksForTests)) throw new Error("the stored address isn't a Slack or Teams webhook");
      const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload(r.kind, a)), redirect: "manual", signal: AbortSignal.timeout(10_000) });
      if (res.status >= 300) error = `${CHANNEL_NAMES[r.kind]} answered ${res.status}${res.status === 404 || res.status === 403 ? " (the webhook may have been removed)" : ""}`;
    } catch (e) {
      error = (e as Error).message;
    }
    if (error) log(`alert to ${r.kind} for ${orgId}: ${error}`);
    await db.query("UPDATE alert_channels SET last_error = $3 WHERE org_id = $1 AND kind = $2", [orgId, r.kind, error]);
    results.push({ kind: r.kind, error });
  }
  return results;
}
