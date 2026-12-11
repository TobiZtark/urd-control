// Approvals by role: a machine asks, another person with the approver role answers, the answer is signed.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { checkPolicy } from "../src/companyPolicy.js";
import { FakeMachine, googleUser, linkFrom, startControl, tokenFrom, type Control } from "./helpers.js";

let c: Control;
let ada: ReturnType<Control["browser"]>; // owner
let vic: ReturnType<Control["browser"]>; // approver
let bob: ReturnType<Control["browser"]>; // member
let val: ReturnType<Control["browser"]>; // viewer
let bobMac: FakeMachine;
let adaMac: FakeMachine;
let key = "";

const join = async (email: string, sub: string, role: string) => {
  await ada.post("/invites", { email, role });
  const b = c.browser();
  await b.signIn("google", googleUser(sub, email));
  await b.get(`/join/${linkFrom(c.mails.at(-1)!.text)}`);
  return b;
};
const ask = (m: FakeMachine, seq: number, over: Record<string, unknown> = {}) =>
  m.post("/api/v1/approvals", { seq, tool: "Bash", tier: "high", what: "npm publish", summary: "Publishes a package", explain: "Publish the package to npm", agent: "claude-code", project: "shop-api", cwd: "/Users/bob/shop-api", rules: ["package-publish"], waitMs: 60_000, ...over });
before(async () => {
  c = await startControl();
  ada = c.browser();
  await ada.signIn("google", googleUser("g-1", "ada@acme.test"));
  await ada.post("/orgs", { name: "Acme" });
  vic = await join("vic@acme.test", "g-2", "approver");
  bob = await join("bob@acme.test", "g-3", "member");
  val = await join("val@acme.test", "g-4", "viewer");
  bobMac = new FakeMachine(c.url);
  key = (await bobMac.enroll(tokenFrom((await bob.post("/install/token")).text), "bob-mac")).json.policyKey;
  adaMac = new FakeMachine(c.url);
  await adaMac.enroll(tokenFrom((await ada.post("/install/token")).text), "ada-mac");
  await ada.post("/policy/publish", { yaml: "version: 1\napprovals:\n  by: approvers\n  waitMinutes: 5\n", note: "Approvers answer" });
});
after(() => c.close());

test("the approvals setting is checked like the rest of the policy", () => {
  assert.deepEqual(checkPolicy("version: 1\napprovals:\n  by: approvers\n  checks: [package-publish]\n  waitMinutes: 10\n").errors, []);
  assert.match(checkPolicy("version: 1\napprovals:\n  by: managers\n").errors[0]!, /by should be person/);
  assert.match(checkPolicy("version: 1\napprovals:\n  waitMinutes: 90\n").errors[0]!, /from 1 to 30/);
});

test("a machine's request reaches the other approvers, and the signed answer names exactly what was asked", async () => {
  c.mails.length = 0;
  const asked = await ask(bobMac, 41);
  assert.equal(asked.status, 200);
  assert.equal(asked.json.approvers, 2);
  assert.deepEqual(c.mails.map((m) => m.to).sort(), ["ada@acme.test", "vic@acme.test"], "Bob isn't asked to approve his own");
  assert.match(c.mails[0]!.subject, /Approval needed: Publish the package to npm/);

  const pending = await bobMac.post("/api/v1/approvals/answer", { id: asked.json.id, waitMs: 0 });
  assert.equal(pending.json.status, "waiting");

  // Bob sees his request but can't answer it; a viewer can't either.
  assert.match((await bob.get("/approvals")).text, /Waiting for an approver/);
  assert.equal((await bob.post(`/approvals/${asked.json.id}`, { answer: "allow" })).status, 403);
  assert.equal((await val.post(`/approvals/${asked.json.id}`, { answer: "allow" })).status, 403);

  const page = (await vic.get("/approvals")).text;
  assert.match(page, /bob@acme.test's agent \(claude-code\) on bob-mac/);
  assert.match(page, /http-equiv="refresh"/);
  const yes = await vic.post(`/approvals/${asked.json.id}`, { answer: "allow", note: "Release day" });
  assert.match(decodeURIComponent(yes.location ?? ""), /Approved/);

  const got = await bobMac.post("/api/v1/approvals/answer", { id: asked.json.id, waitMs: 0 });
  assert.equal(got.json.status, "allow");
  assert.ok(crypto.verify(null, Buffer.from(got.json.doc), crypto.createPublicKey(key), Buffer.from(got.json.sig, "base64")));
  const doc = JSON.parse(got.json.doc);
  assert.equal(doc.kind, "urd-approval");
  assert.equal(doc.machine, bobMac.id);
  assert.equal(doc.seq, 41);
  assert.equal(doc.answer, "allow");
  assert.equal(doc.by, "vic@acme.test");
  assert.equal(doc.note, "Release day");
  assert.equal(doc.request, crypto.createHash("sha256").update(asked.sent.body).digest("hex"), "bound to the exact request");
  assert.match((await ada.get("/audit")).text, /approval allowed/);

  // Only the first answer counts.
  assert.match(decodeURIComponent((await ada.post(`/approvals/${asked.json.id}`, { answer: "deny" })).location ?? ""), /already answered/);
});

test("approvers can't answer their own machine's requests; another approver can", async () => {
  const asked = await ask(adaMac, 7, { what: "git push origin main", explain: "Push to main" });
  assert.match((await ada.get("/approvals")).text, /This is your machine, so another approver has to answer it/);
  assert.match(decodeURIComponent((await ada.post(`/approvals/${asked.json.id}`, { answer: "allow" })).location ?? ""), /your own machine/);
  await vic.post(`/approvals/${asked.json.id}`, { answer: "deny", note: "Open a pull request" });
  const got = await adaMac.post("/api/v1/approvals/answer", { id: asked.json.id, waitMs: 0 });
  assert.equal(got.json.status, "deny");
  assert.equal(JSON.parse(got.json.doc).note, "Open a pull request");
});

test("a machine waiting for an answer gets it as soon as it's given", async () => {
  const asked = await ask(bobMac, 42);
  const waiting = bobMac.post("/api/v1/approvals/answer", { id: asked.json.id, waitMs: 8000 });
  await new Promise((r) => setTimeout(r, 500));
  const t = Date.now();
  await vic.post(`/approvals/${asked.json.id}`, { answer: "allow" });
  const got = await waiting;
  assert.equal(got.json.status, "allow");
  assert.ok(Date.now() - t < 2000);
});

test("a request nobody answers in time expires and can't be answered after", async () => {
  const asked = await ask(bobMac, 43, { waitMs: 1000 });
  await new Promise((r) => setTimeout(r, 1300));
  assert.equal((await bobMac.post("/api/v1/approvals/answer", { id: asked.json.id, waitMs: 0 })).json.status, "expired");
  assert.match(decodeURIComponent((await vic.post(`/approvals/${asked.json.id}`, { answer: "allow" })).location ?? ""), /ran out of time/);
  assert.match((await vic.get("/approvals")).text, /No answer in time/);
});

test("one machine can't read another machine's answers, or another company's", async () => {
  const asked = await ask(bobMac, 44);
  assert.equal((await adaMac.post("/api/v1/approvals/answer", { id: asked.json.id, waitMs: 0 })).status, 404);
  const other = c.browser();
  await other.signIn("google", googleUser("g-9", "eve@other.test"));
  await other.post("/orgs", { name: "Other" });
  assert.match(decodeURIComponent((await other.post(`/approvals/${asked.json.id}`, { answer: "allow" })).location ?? ""), /wasn&#39;t found|wasn't found/);
});
