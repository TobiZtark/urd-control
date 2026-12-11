// Alerts in Slack or Teams: approval requests and unprotected machines, posted where approvers look.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { checkWebhook } from "../src/alerts.js";
import { alertUnhealthy } from "../src/machines.js";
import { FakeMachine, googleUser, linkFrom, startControl, tokenFrom, type Control } from "./helpers.js";

// Stand-ins for Slack and Teams.
const posts: Array<{ path: string; body: any }> = [];
let failWith = 0;
const hooks = http.createServer(async (req, res) => {
  let b = "";
  for await (const c of req) b += c;
  posts.push({ path: req.url!, body: JSON.parse(b) });
  res.statusCode = failWith || 200;
  res.end("ok");
});
await new Promise<void>((r) => hooks.listen(0, "127.0.0.1", r));
const hookUrl = (p: string) => `http://127.0.0.1:${(hooks.address() as any).port}${p}`;

let c: Control;
let ada: ReturnType<Control["browser"]>;
let bob: ReturnType<Control["browser"]>;
before(async () => {
  c = await startControl({ localWebhooksForTests: true });
  ada = c.browser();
  await ada.signIn("google", googleUser("g-1", "ada@acme.test"));
  await ada.post("/orgs", { name: "Acme" });
  await ada.post("/invites", { email: "bob@acme.test", role: "member" });
  bob = c.browser();
  await bob.signIn("google", googleUser("g-2", "bob@acme.test"));
  await bob.get(`/join/${linkFrom(c.mails.at(-1)!.text)}`);
});
after(async () => {
  await c.close();
  hooks.close();
});

test("only Slack's and Microsoft's webhook addresses are accepted", () => {
  assert.equal(checkWebhook("slack", "https://hooks.slack.com/services/T0/B0/xyz"), null);
  assert.match(checkWebhook("slack", "https://evil.example/services/x")!, /hooks.slack.com/);
  assert.match(checkWebhook("slack", "http://hooks.slack.com/services/x")!, /https/);
  assert.match(checkWebhook("slack", "https://hooks.slack.com:8443/services/x")!, /no port/);
  assert.equal(checkWebhook("teams", "https://prod-12.canadacentral.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=x".replace(":443", "")), null);
  assert.equal(checkWebhook("teams", "https://default1234.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/x"), null);
  assert.match(checkWebhook("teams", "https://169.254.169.254/latest/meta-data")!, /Teams workflow/);
  assert.match(checkWebhook("slack", "http://127.0.0.1/x")!, /https/, "local only in tests");
});

test("an admin sets a channel; the address is stored encrypted and never shown again; a test arrives", async () => {
  const bad = await ada.post("/settings/alerts/slack", { do: "save", url: "https://example.com/hook" });
  assert.match(decodeURIComponent(bad.location!), /hooks.slack.com/);
  await ada.post("/settings/alerts/slack", { do: "save", url: hookUrl("/slack/T0/B0/secretpart") });
  await ada.post("/settings/alerts/teams", { do: "save", url: hookUrl("/teams/workflow") });
  const [row] = await c.db.query<{ url_sealed: string }>("SELECT url_sealed FROM alert_channels WHERE kind = 'slack'");
  assert.doesNotMatch((await ada.get("/settings")).text, /secretpart/);
  assert.ok(row!.url_sealed);
  posts.length = 0;
  const t = await ada.post("/settings/alerts/slack", { do: "test" });
  assert.match(decodeURIComponent(t.location!), /Test sent to Slack/);
  assert.equal(posts.length, 1);
  assert.equal(posts[0]!.body.text, "Test from Urd");
  assert.equal((await bob.post("/settings/alerts/slack", { do: "save", url: hookUrl("/x") })).status, 403);
});

test("an approval request is posted to Slack and Teams with a button to answer it", async () => {
  await ada.post("/policy/publish", { yaml: "version: 1\napprovals:\n  by: approvers\n", note: "" });
  const m = new FakeMachine(c.url);
  await m.enroll(tokenFrom((await bob.post("/install/token")).text), "bob-mac");
  posts.length = 0;
  await m.post("/api/v1/approvals", { seq: 3, tool: "Bash", tier: "high", what: "terraform destroy -auto-approve", summary: "Destroys the infrastructure it manages", explain: "Delete cloud resources (terraform destroy)", agent: "claude-code", project: "infra", cwd: null, rules: ["cloud-delete"], waitMs: 120_000 });
  for (let i = 0; i < 20 && posts.length < 2; i++) await new Promise((r) => setTimeout(r, 50));
  const slack = posts.find((p) => p.path.startsWith("/slack"))!.body;
  assert.match(slack.text, /Approval needed: Delete cloud resources \(terraform destroy\)/);
  assert.match(JSON.stringify(slack.blocks), /terraform destroy -auto-approve/);
  assert.equal(slack.blocks[1].elements[0].url, `${c.url}/approvals`);
  const teams = posts.find((p) => p.path.startsWith("/teams"))!.body;
  assert.equal(teams.attachments[0].contentType, "application/vnd.microsoft.card.adaptive");
  assert.equal(teams.attachments[0].content.actions[0].url, `${c.url}/approvals`);
  // Slack's formatting characters in a command can't turn into links or mentions.
  posts.length = 0;
  await m.post("/api/v1/approvals", { seq: 4, tool: "Bash", tier: "high", what: "echo <!channel> <https://evil.example|click>", summary: "x", explain: "x", agent: "claude-code", project: "infra", cwd: null, rules: [], waitMs: 120_000 });
  for (let i = 0; i < 20 && posts.length < 2; i++) await new Promise((r) => setTimeout(r, 50));
  const text = JSON.stringify(posts.find((p) => p.path.startsWith("/slack"))!.body.blocks);
  assert.doesNotMatch(text, /<!channel>/);
  assert.match(text, /&lt;!channel&gt;/);
});

test("a machine that stops being protected is posted too; a failing webhook is shown in Settings", async () => {
  await c.db.query("UPDATE machines SET status = '{\"daemon\": false}', last_seen = now(), alerted_at = NULL");
  posts.length = 0;
  failWith = 404;
  await alertUnhealthy(c.db, { publicUrl: c.url, localWebhooksForTests: true } as any, async () => {});
  failWith = 0;
  assert.ok(posts.some((p) => /bob-mac may not be protected by Urd/.test(p.body.text ?? JSON.stringify(p.body))));
  assert.match((await ada.get("/settings")).text, /Last post failed: Slack answered 404 \(the webhook may have been removed\)/);
  await ada.post("/settings/alerts/teams", { do: "remove" });
  assert.equal((await c.db.query("SELECT 1 FROM alert_channels WHERE kind = 'teams'")).length, 0);
});
