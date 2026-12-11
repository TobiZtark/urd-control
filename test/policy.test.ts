// Company policy: checked before publishing, signed with the company's own key, fetched by machines.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { checkPolicy, STARTER_POLICY } from "../src/companyPolicy.js";
import { FakeMachine, googleUser, linkFrom, startControl, tokenFrom, type Control } from "./helpers.js";

test("a policy is checked the way Urd reads it, with mistakes in plain words", () => {
  assert.deepEqual(checkPolicy(STARTER_POLICY), { errors: [], notes: [] });
  const bad = checkPolicy(`version: 1
paths:
  secret: ["x"]
detectors:
  git-force-push: severe
  git-forse-push: high
rules:
  - id: a
    tier: high
  - id: a
    tier: critical
    command: "psql (prod"
`);
  assert.ok(bad.errors.some((e) => /"secret" isn't a setting Urd knows/.test(e)));
  assert.ok(bad.errors.some((e) => /git-force-push should be low, medium, high or critical/.test(e)));
  assert.ok(bad.errors.some((e) => /Rule "a": needs at least one of tool, command or path/.test(e)));
  assert.ok(bad.errors.some((e) => /the id is used twice/.test(e)));
  assert.ok(bad.errors.some((e) => /isn't a pattern Urd can read/.test(e)));
  assert.ok(bad.notes.some((n) => /"git-forse-push" isn't one of Urd's checks/.test(n)));
  assert.match(checkPolicy("version: [").errors[0]!, /isn't valid YAML/);
  assert.match(checkPolicy("paths: {}").errors[0]!, /version: 1/);
});

const POLICY = `version: 1
detectors:
  git-force-push: critical
rules:
  - id: no-prod-db
    tier: critical
    command: "psql .*prod"
    reason: Agents don't touch the production database
`;

let c: Control;
let owner: ReturnType<Control["browser"]>;
let viewer: ReturnType<Control["browser"]>;
let m: FakeMachine;
let pinned = "";
before(async () => {
  c = await startControl({ keyEncryptionKey: crypto.randomBytes(32).toString("base64") });
  owner = c.browser();
  await owner.signIn("google", googleUser("g-1", "ada@acme.test"));
  await owner.post("/orgs", { name: "Acme" });
  await owner.post("/invites", { email: "vic@acme.test", role: "viewer" });
  viewer = c.browser();
  await viewer.signIn("google", googleUser("g-2", "vic@acme.test"));
  await viewer.get(`/join/${linkFrom(c.mails.at(-1)!.text)}`);
  m = new FakeMachine(c.url);
  const e = await m.enroll(tokenFrom((await owner.post("/install/token")).text), "ada-mac");
  pinned = e.json.policyKey;
});
after(() => c.close());

test("joining gives the machine the company's policy key, and the private half is stored encrypted", async () => {
  assert.equal(crypto.createPublicKey(pinned).asymmetricKeyType, "ed25519");
  const [row] = await c.db.query<{ policy_key_priv: string }>("SELECT policy_key_priv FROM organizations");
  assert.match(row!.policy_key_priv, /^v1:/);
  assert.doesNotMatch(row!.policy_key_priv, /PRIVATE KEY/);
  const hb = await m.post("/api/v1/heartbeat", { status: { daemon: true } });
  assert.equal(hb.json.policyVersion, 0);
  assert.equal(hb.json.policyKey, pinned, "the same key every time");
  assert.equal((await m.post("/api/v1/policy", {})).json.version, 0);
});

test("a policy with mistakes isn't published; a good one is signed, and machines can check it", async () => {
  const broken = await owner.post("/policy/publish", { yaml: "version: 1\ndetectors:\n  git-force-push: severe\n", note: "" });
  assert.match(broken.text, /Fix these before publishing/);
  assert.equal((await c.db.query("SELECT 1 FROM company_policies")).length, 0);

  const checked = await owner.post("/policy/check", { yaml: POLICY, note: "" });
  assert.match(checked.text, /This policy reads correctly/);

  const done = await owner.post("/policy/publish", { yaml: POLICY, note: "Production database is off limits" });
  assert.ok([302, 303].includes(done.status));
  assert.match(decodeURIComponent(done.location ?? ""), /Version 1 published/);
  assert.equal((await m.post("/api/v1/heartbeat", { status: { daemon: true } })).json.policyVersion, 1);
  const got = (await m.post("/api/v1/policy", {})).json;
  assert.ok(crypto.verify(null, Buffer.from(got.doc), crypto.createPublicKey(pinned), Buffer.from(got.sig, "base64")), "signed with the pinned key");
  const doc = JSON.parse(got.doc);
  assert.equal(doc.kind, "urd-company-policy");
  assert.equal(doc.version, 1);
  assert.equal(doc.yaml, POLICY);
  assert.equal(doc.publishedBy, "ada@acme.test");
  assert.match((await owner.get("/audit")).text, /policy published/);

  // Publishing the same text again does nothing.
  assert.match((await owner.post("/policy/publish", { yaml: POLICY, note: "" })).text, /same as version 1/);
});

test("the console shows which machines have applied it, and why one hasn't", async () => {
  await m.post("/api/v1/heartbeat", { status: { daemon: true, companyPolicy: { version: 1, latest: 1, error: null } } });
  const m2 = new FakeMachine(c.url);
  await m2.enroll(tokenFrom((await owner.post("/install/token")).text), "old-mac");
  await m2.post("/api/v1/heartbeat", { status: { daemon: true } });
  const page = (await owner.get("/policy")).text;
  assert.match(page, /1 of 2 machines has applied it/);
  assert.match(page, /old-mac<\/strong>: Its Urd is too old for company policies/);
  assert.match((await owner.get("/machines")).text, /Policy v1 applied/);

  await m2.post("/api/v1/heartbeat", { status: { daemon: true, companyPolicy: { version: 0, latest: 1, error: "its signature doesn't match the company's policy key" } } });
  assert.match((await owner.get("/policy")).text, /Policy v1 not applied: its signature doesn&#39;t match/);
});

test("only owners and admins change it; others can read it; an earlier version can be published again", async () => {
  const v = (await viewer.get("/policy")).text;
  assert.match(v, /Agents don&#39;t touch the production database/);
  assert.doesNotMatch(v, /Publish as version/);
  assert.equal((await viewer.post("/policy/publish", { yaml: STARTER_POLICY, note: "" })).status, 403);

  await owner.post("/policy/publish", { yaml: STARTER_POLICY, note: "Start over" });
  const back = await owner.post("/policy/publish", { yaml: POLICY, note: "Back to version 1" });
  assert.match(decodeURIComponent(back.location ?? ""), /Version 3 published/);
  const doc = JSON.parse((await m.post("/api/v1/policy", {})).json.doc);
  assert.equal(doc.version, 3, "going back is a new version, so machines don't refuse it as older");
  assert.equal(doc.yaml, POLICY);
});

test("another company's machine can't read this company's policy", async () => {
  const other = c.browser();
  await other.signIn("google", googleUser("g-9", "eve@other.test"));
  await other.post("/orgs", { name: "Other" });
  const m3 = new FakeMachine(c.url);
  const e = await m3.enroll(tokenFrom((await other.post("/install/token")).text), "eve-mac");
  assert.notEqual(e.json.policyKey, pinned, "each company has its own key");
  assert.equal((await m3.post("/api/v1/policy", {})).json.version, 0);
});
