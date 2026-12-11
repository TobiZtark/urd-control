// Machines and health: admins hear, once, about machines that went quiet or where Urd stopped.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { alertUnhealthy } from "../src/machines.js";
import { FakeMachine, googleUser, startControl, tokenFrom, type Control } from "./helpers.js";

let c: Control;
let owner: ReturnType<Control["browser"]>;
let m: FakeMachine;
const sent: Array<{ to: string; subject: string; text: string }> = [];
const cfg = () => ({ publicUrl: c.url }) as any;
const run = () => alertUnhealthy(c.db, cfg(), async (x) => void sent.push(x));

before(async () => {
  c = await startControl();
  owner = c.browser();
  await owner.signIn("google", googleUser("g-1", "ada@acme.test"));
  await owner.post("/orgs", { name: "Acme" });
  m = new FakeMachine(c.url);
  await m.enroll(tokenFrom((await owner.post("/install/token")).text), "build-box");
  await m.post("/api/v1/heartbeat", { status: { daemon: true } });
});
after(() => c.close());

test("a machine that stops checking in is reported once to owners and admins, and again only after it recovers", async () => {
  assert.equal(await run(), 0, "healthy");
  await c.db.query("UPDATE machines SET last_seen = now() - interval '31 minutes'");
  assert.equal(await run(), 1);
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.to, "ada@acme.test");
  assert.match(sent[0]!.subject, /build-box needs a look/);
  assert.match(sent[0]!.text, /no check-in for 30 minutes/);
  assert.match((await owner.get("/machines")).text, /Quiet/);
  assert.equal(await run(), 0, "once");

  await m.post("/api/v1/heartbeat", { status: { daemon: true } });
  assert.match((await owner.get("/machines")).text, /Fine/);
  await c.db.query("UPDATE machines SET last_seen = now() - interval '31 minutes'");
  assert.equal(await run(), 1, "a new problem after recovering is reported");
});

test("Urd stopping on a machine is reported straight away, as stopped rather than quiet", async () => {
  await m.post("/api/v1/heartbeat", { status: { daemon: true } });
  sent.length = 0;
  await m.post("/api/v1/heartbeat", { status: { daemon: false, stopping: true } });
  assert.match((await owner.get("/machines")).text, /Urd stopped/);
  assert.equal(await run(), 1);
  assert.match(sent[0]!.text, /Urd was stopped on it/);
  assert.match((await owner.get("/audit")).text, /urd stopped/);
});

test("removed machines aren't reported", async () => {
  await m.post("/api/v1/heartbeat", { status: { daemon: true } });
  await owner.post(`/machines/${m.id}/revoke`);
  await c.db.query("UPDATE machines SET last_seen = now() - interval '2 hours'");
  assert.equal(await run(), 0);
});
