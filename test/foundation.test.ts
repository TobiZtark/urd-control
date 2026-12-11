// Foundation and enrolment: signing in, companies, roles, invitations, company accounts, machines.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { FakeMachine, googleUser, linkFrom, msUser, OTHER_TENANT, startControl, TENANT, tokenFrom, type Control } from "./helpers.js";

let c: Control;
before(async () => (c = await startControl()));
after(() => c.close());

test("signing in with Google makes an account and a session; a replayed or forged sign-in doesn't", async () => {
  const b = c.browser();
  const r = await b.signIn("google", googleUser("g-owner", "ada@acme.test"));
  assert.equal(r.status, 303);
  assert.equal(r.location, "/");
  assert.ok(b.cookies.has("urd_session"));
  assert.match((await b.get("/")).text, /Set up your company/);

  // The same sign-in state can't be used twice.
  const start = await c.browser().get("/login/google");
  const u = new URL(start.location!);
  const x = c.browser();
  const code = c.google.code(googleUser("g-x", "x@acme.test"), u.searchParams.get("nonce"));
  assert.equal((await x.get(`/auth/google?code=${code}&state=${u.searchParams.get("state")}`)).status, 303);
  const again = await x.get(`/auth/google?code=${code}&state=${u.searchParams.get("state")}`);
  assert.match(again.location!, /error=/);

  // A token meant for another app, or with the wrong nonce, is refused.
  const y = c.browser();
  const s2 = new URL((await y.get("/login/google")).location!);
  const wrongAud = c.google.code({ ...googleUser("g-y", "y@acme.test"), aud: "someone-else" }, s2.searchParams.get("nonce"));
  assert.match((await y.get(`/auth/google?code=${wrongAud}&state=${s2.searchParams.get("state")}`)).location!, /error=/);
  const s3 = new URL((await y.get("/login/google")).location!);
  const wrongNonce = c.google.code(googleUser("g-y", "y@acme.test"), "not-the-nonce");
  assert.match((await y.get(`/auth/google?code=${wrongNonce}&state=${s3.searchParams.get("state")}`)).location!, /error=/);
  assert.ok(!y.cookies.has("urd_session"));
});

test("Microsoft: the token's issuer must name its own tenant, and personal accounts are turned away", async () => {
  const b = c.browser();
  const bad = await b.signIn("microsoft", { ...msUser("o-1", "a@corp.test"), iss: `https://login.microsoftonline.com/${OTHER_TENANT}/v2.0` });
  assert.match(bad.location!, /error=.*issuer/);
  const personal = await b.signIn("microsoft", msUser("o-2", "me@outlook.test", "9188040d-6c67-4c5b-b112-36a304b66dad"));
  assert.match(decodeURIComponent(personal.location!), /work or school/);
  assert.equal((await b.signIn("microsoft", msUser("o-3", "a@corp.test"))).location, "/");
});

const owner = () => {
  const b = c.browser();
  return b;
};
let ownerB: ReturnType<typeof owner>;

test("creating a company makes you its owner; changes need the control centre's own pages", async () => {
  ownerB = c.browser();
  await ownerB.signIn("google", googleUser("g-owner", "ada@acme.test"));
  assert.equal((await ownerB.post("/orgs", { name: "Acme <script>alert(1)</script>" }, { origin: "https://evil.test" })).status, 403);
  assert.equal((await ownerB.post("/orgs", { name: "Acme <script>alert(1)</script>" }, { origin: "" })).status, 403);
  assert.equal((await ownerB.post("/orgs", { name: "Acme <script>alert(1)</script>" })).status, 303);
  const home = (await ownerB.get("/")).text;
  assert.match(home, /Acme &lt;script&gt;/, "names are escaped");
  assert.doesNotMatch(home, /<script>alert/);
  assert.equal((await ownerB.get("/people")).status, 200);
});

let memberB: ReturnType<typeof owner>;

test("an invitation by email lets that person join, once, with the role chosen", async () => {
  assert.equal((await ownerB.post("/invites", { email: "Bob@Acme.test", role: "member" })).status, 303);
  const mail = c.mails.at(-1)!;
  assert.equal(mail.to, "bob@acme.test");
  const token = linkFrom(mail.text);
  assert.ok(token);

  // Someone else, signed in as another verified address, can't take it.
  const eve = c.browser();
  await eve.signIn("google", googleUser("g-eve", "eve@other.test"));
  assert.equal((await eve.get(`/join/${token}`)).status, 403);

  memberB = c.browser();
  const r = await memberB.signIn("google", googleUser("g-bob", "bob@acme.test"), `/join/${token}`);
  assert.equal(r.location, `/join/${token}`);
  assert.equal((await memberB.get(`/join/${token}`)).location, "/install?welcome=1");
  assert.equal((await c.browser().get(`/join/${token}`)).status, 303, "signed out: sent to sign in");
  const reuse = c.browser();
  await reuse.signIn("google", googleUser("g-bob2", "bob@acme.test"));
  assert.equal((await reuse.get(`/join/${token}`)).status, 410, "used once");
});

test("roles decide what each person can see and change", async () => {
  assert.equal((await memberB.get("/people")).status, 403);
  assert.equal((await memberB.get("/settings")).status, 403);
  assert.equal((await memberB.get("/machines")).status, 200);
  assert.equal((await memberB.post("/invites", { email: "x@acme.test", role: "admin" })).status, 403);

  // An admin can't make owners.
  await ownerB.post("/invites", { email: "cat@acme.test", role: "admin" });
  const adminB = c.browser();
  await adminB.signIn("google", googleUser("g-cat", "cat@acme.test"));
  await adminB.get(`/join/${linkFrom(c.mails.at(-1)!.text)}`);
  const r = await adminB.post("/invites", { email: "dan@acme.test", role: "owner" });
  assert.match(decodeURIComponent(r.location!), /Only an owner/);
  assert.equal((await adminB.get("/people")).status, 200);
});

test("people can join with a company Google Workspace or Microsoft account when it's turned on, with roles from Entra groups", async () => {
  const slug = "acme-script-alert-1-script";
  const outsider = c.browser();
  await outsider.signIn("google", googleUser("g-o", "o@acme.test", { hd: "acme.test" }));
  assert.equal((await outsider.get(`/enroll/${slug}`)).status, 404, "off until turned on");

  await ownerB.post("/settings", { selfEnroll: "on", domains: "acme.test", entraTenant: TENANT, groupRoles: "grp-sec approver\ngrp-it admin" });

  const g = c.browser();
  await g.signIn("google", googleUser("g-ws", "wes@acme.test", { hd: "acme.test" }));
  assert.equal((await g.get(`/enroll/${slug}`)).location, "/install?welcome=1");

  // A personal Gmail with a matching-looking address isn't a Workspace account.
  const fake = c.browser();
  await fake.signIn("google", googleUser("g-fake", "acme.test@gmail.test"));
  assert.equal((await fake.get(`/enroll/${slug}`)).status, 403);

  const ms = c.browser();
  await ms.signIn("microsoft", msUser("o-sec", "sam@acme.test", TENANT, { groups: ["grp-sec", "grp-other"] }));
  assert.equal((await ms.get(`/enroll/${slug}`)).location, "/install?welcome=1");
  assert.match((await ownerB.get("/people")).text, /sam@acme\.test[\s\S]*?selected>Approver/);

  // Another company's tenant, even with an acme address: no.
  const other = c.browser();
  await other.signIn("microsoft", msUser("o-x", "sam@acme.test", OTHER_TENANT));
  assert.equal((await other.get(`/enroll/${slug}`)).status, 403);

  // Groups change: the role follows at the next sign-in.
  await ms.signIn("microsoft", msUser("o-sec", "sam@acme.test", TENANT, { groups: ["grp-it"] }));
  assert.match((await ownerB.get("/people")).text, /sam@acme\.test[\s\S]*?selected>Admin/);
});

let machine: FakeMachine;

test("a machine joins with a one-time command and checks in with signed requests", async () => {
  const page = await memberB.post("/install/token");
  const token = tokenFrom(page.text);
  assert.ok(token, "the command is shown");
  machine = new FakeMachine(c.url);
  const e = await machine.enroll(token);
  assert.equal(e.status, 200);
  assert.match(e.json.org.name, /Acme/);
  assert.equal((await new FakeMachine(c.url).enroll(token)).status, 403, "once only");

  const hb = await machine.post("/api/v1/heartbeat", { urdVersion: "0.15.0", status: { daemon: true, agents: 2 } });
  assert.equal(hb.status, 200);
  const list = (await memberB.get("/machines")).text;
  assert.match(list, /dev-mac/);
  assert.match(list, /Fine/);
  assert.match(list, /2 agents connected/);
  assert.match((await ownerB.get("/machines")).text, /bob@acme\.test/);
});

test("signed requests can't be replayed, forged, or sent from a removed machine", async () => {
  const hb = await machine.post("/api/v1/heartbeat", { status: { daemon: true } });
  const replay = await fetch(c.url + "/api/v1/heartbeat", { method: "POST", headers: hb.sent.headers, body: hb.sent.body });
  assert.equal(replay.status, 409);
  const other = new FakeMachine(c.url);
  assert.equal((await machine.post("/api/v1/heartbeat", {}, { key: other.keys.privateKey })).status, 401);
  assert.equal((await machine.post("/api/v1/heartbeat", {}, { time: Date.now() - 10 * 60_000 })).status, 401, "too old");
  const tampered = machine.signed("/api/v1/heartbeat", { status: { daemon: true } });
  assert.equal((await fetch(c.url + "/api/v1/heartbeat", { method: "POST", headers: tampered.headers, body: JSON.stringify({ status: { daemon: false } }) })).status, 401);

  // An admin removes the machine: it's refused from then on.
  const id = machine.id;
  assert.equal((await ownerB.post(`/machines/${id}/revoke`)).status, 303);
  const after = await machine.post("/api/v1/heartbeat", {});
  assert.equal(after.status, 403);
  assert.equal(after.json.revoked, true);
});

test("removing a person stops their machines and their unused commands", async () => {
  const cmd = tokenFrom((await memberB.post("/install/token")).text);
  const m2 = new FakeMachine(c.url);
  await m2.enroll(tokenFrom((await memberB.post("/install/token")).text), "bob-laptop");
  assert.equal((await m2.post("/api/v1/heartbeat", {})).status, 200);
  const bobId = (await c.db.query<{ id: string }>("SELECT id FROM users WHERE email = 'bob@acme.test'"))[0]!.id;
  await ownerB.post(`/members/${bobId}/remove`);
  assert.equal((await m2.post("/api/v1/heartbeat", {})).status, 403);
  assert.equal((await new FakeMachine(c.url).enroll(cmd)).status, 403);
  assert.equal((await memberB.get("/machines")).status, 303, "no longer in the company");
});

test("every change is in the company's activity log", async () => {
  const log = (await ownerB.get("/audit")).text;
  for (const a of ["company created", "invited", "joined", "settings changed", "machine enrolled", "machine removed", "member removed", "role from groups"]) assert.match(log, new RegExp(a), a);
});
