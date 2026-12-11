// Cloud machines and servers: one token for many machines, and no alarms when they scale down.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { alertUnhealthy } from "../src/machines.js";
import { FakeMachine, googleUser, linkFrom, startControl, type Control } from "./helpers.js";

let c: Control;
let ada: ReturnType<Control["browser"]>;
let bob: ReturnType<Control["browser"]>;
const cloudToken = (html: string) => /--enroll \S+ (urd_enroll_[\w-]+)/.exec(html)?.[1] ?? "";

before(async () => {
  c = await startControl();
  ada = c.browser();
  await ada.signIn("google", googleUser("g-1", "ada@acme.test"));
  await ada.post("/orgs", { name: "Acme" });
  await ada.post("/invites", { email: "bob@acme.test", role: "member" });
  bob = c.browser();
  await bob.signIn("google", googleUser("g-2", "bob@acme.test"));
  await bob.get(`/join/${linkFrom(c.mails.at(-1)!.text)}`);
});
after(() => c.close());

test("one cloud token joins up to its number of machines, then stops", async () => {
  const page = await ada.post("/install/cloud-token", { label: "build servers", uses: "2", days: "30" });
  assert.match(page.text, /sudo urd install --user AGENT_USER --enroll/);
  assert.match(page.text, /cloud-init|startup script/);
  const token = cloudToken(page.text);
  assert.ok(token);
  const a = new FakeMachine(c.url);
  const b = new FakeMachine(c.url);
  const d = new FakeMachine(c.url);
  assert.equal((await a.enroll(token, "build-1")).status, 200);
  assert.equal((await b.enroll(token, "build-2")).status, 200);
  assert.equal((await d.enroll(token, "build-3")).status, 403);
  const machines = (await ada.get("/machines")).text;
  assert.match(machines, /build-1/);
  assert.match(machines, /Cloud machine: build servers/);
  assert.match((await ada.get("/audit")).text, /cloud token made/);
});

test("only admins make cloud tokens, and a revoked one stops working", async () => {
  assert.equal((await bob.post("/install/cloud-token", { label: "mine", uses: "5", days: "5" })).status, 403);
  assert.doesNotMatch((await bob.get("/install")).text, /Cloud machines and servers/);
  assert.match((await ada.post("/install/cloud-token", { label: "x", uses: "5000", days: "5" })).text, /1 to 1,000 machines/);
  const token = cloudToken((await ada.post("/install/cloud-token", { label: "ci", uses: "10", days: "7" })).text);
  const id = /action="\/install\/cloud-token\/(etk_[\w-]+)\/revoke"/.exec((await ada.get("/install")).text)![1];
  await ada.post(`/install/cloud-token/${id}/revoke`);
  assert.equal((await new FakeMachine(c.url).enroll(token, "ci-1")).status, 403);
});

test("a cloud machine shutting down or going quiet isn't an alarm; Urd stopping while it runs is", async () => {
  const token = cloudToken((await ada.post("/install/cloud-token", { label: "agents", uses: "3", days: "7" })).text);
  const up = new FakeMachine(c.url);
  const down = new FakeMachine(c.url);
  await up.enroll(token, "agent-1");
  await down.enroll(token, "agent-2");
  await c.db.query("UPDATE machines SET alerted_at = now() WHERE kind = 'person' OR hostname LIKE 'build-%'");
  await down.post("/api/v1/heartbeat", { status: { daemon: false, stopping: true } });
  await up.post("/api/v1/heartbeat", { status: { daemon: true } });
  await c.db.query("UPDATE machines SET last_seen = now() - interval '2 hours' WHERE hostname = 'agent-1'");
  const mails: Array<{ subject: string; text: string }> = [];
  await alertUnhealthy(c.db, { publicUrl: c.url } as any, async (m) => void mails.push(m));
  assert.equal(mails.length, 0);
  assert.match((await ada.get("/machines")).text, /Not running/);
  await up.post("/api/v1/heartbeat", { status: { daemon: false } });
  await alertUnhealthy(c.db, { publicUrl: c.url } as any, async (m) => void mails.push(m));
  assert.ok(mails.some((m) => /agent-1/.test(m.text)));
});
