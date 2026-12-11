// Directory sync (SCIM): the calls Microsoft Entra makes, and what they do to access here.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { FakeMachine, googleUser, msUser, startControl, TENANT, tokenFrom, type Control } from "./helpers.js";

let c: Control;
let ada: ReturnType<Control["browser"]>;
let token = "";
const SCIM_TOKEN = /(urd_scim_[\w-]+)/;

const call = async (method: string, path: string, body?: unknown, auth = token) => {
  const r = await fetch(`${c.url}/scim/v2${path}`, {
    method,
    headers: { authorization: `Bearer ${auth}`, ...(body ? { "content-type": "application/scim+json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const t = await r.text();
  return { status: r.status, json: t ? (JSON.parse(t) as any) : null, type: r.headers.get("content-type") };
};
const entraUser = (userName: string, oid: string, extra: Record<string, unknown> = {}) => ({
  schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
  externalId: oid,
  userName,
  active: true,
  displayName: userName.split("@")[0],
  emails: [{ primary: true, type: "work", value: userName }],
  name: { givenName: "Given", familyName: "Family" },
  ...extra,
});
const patch = (...Operations: unknown[]) => ({ schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], Operations });
const roleOf = async (email: string) =>
  (await c.db.query<{ role: string; source: string }>("SELECT m.role, m.source FROM memberships m JOIN users u ON u.id = m.user_id WHERE lower(u.email) = $1", [email]))[0] ?? null;

before(async () => {
  c = await startControl();
  ada = c.browser();
  await ada.signIn("google", googleUser("g-1", "ada@acme.test"));
  await ada.post("/orgs", { name: "Acme" });
  await ada.post("/settings", { domains: "acme.test", entraTenant: TENANT, groupRoles: "Urd Approvers approver\ngrp-admins admin" });
  const page = await ada.post("/settings/scim-token");
  token = SCIM_TOKEN.exec(page.text)?.[1] ?? "";
});
after(() => c.close());

test("only the company's own token works, and it's shown once", async () => {
  assert.ok(token);
  assert.equal((await call("GET", "/Users", undefined, "")).status, 401);
  assert.equal((await call("GET", "/Users", undefined, "urd_scim_" + "x".repeat(40))).status, 401);
  const ok = await call("GET", "/ServiceProviderConfig");
  assert.equal(ok.status, 200);
  assert.match(ok.type!, /application\/scim\+json/);
  assert.equal(ok.json.patch.supported, true);
  const settings = (await ada.get("/settings")).text;
  assert.doesNotMatch(settings, SCIM_TOKEN, "not shown again");
  assert.match(settings, /Turned on by ada@acme.test/);
});

test("Entra's first sync: look up, add, and the person joins when they sign in with Microsoft", async () => {
  const none = await call("GET", `/Users?filter=${encodeURIComponent('userName eq "bob@acme.test"')}`);
  assert.equal(none.json.totalResults, 0);
  assert.deepEqual(none.json.schemas, ["urn:ietf:params:scim:api:messages:2.0:ListResponse"]);
  const made = await call("POST", "/Users", entraUser("bob@acme.test", "oid-bob"));
  assert.equal(made.status, 201);
  assert.equal(made.json.userName, "bob@acme.test");
  assert.equal(made.json.active, true);
  assert.equal((await call("POST", "/Users", entraUser("BOB@acme.test", "oid-bob"))).status, 409, "userName is unique");
  const found = await call("GET", `/Users?filter=${encodeURIComponent('userName eq "bob@acme.test"')}`);
  assert.equal(found.json.Resources[0].id, made.json.id);
  assert.equal(await roleOf("bob@acme.test"), null, "nobody to add until they sign in");

  const bob = c.browser();
  await bob.signIn("microsoft", msUser("oid-bob", "bob@acme.test"));
  assert.deepEqual(await roleOf("bob@acme.test"), { role: "member", source: "scim" });
  assert.match((await ada.get("/people")).text, /from your directory/);
});

test("someone from another tenant with the same address doesn't get in", async () => {
  await call("POST", "/Users", entraUser("eve@acme.test", "oid-eve"));
  const eve = c.browser();
  await eve.signIn("microsoft", msUser("oid-other", "eve@acme.test", "99999999-8888-7777-6666-555555555555"));
  assert.equal(await roleOf("eve@acme.test"), null);
  const unverified = c.browser();
  await unverified.signIn("google", googleUser("g-eve", "eve@acme.test", { email_verified: false }));
  assert.equal(await roleOf("eve@acme.test"), null);
});

test("a person listed by address joins when Google vouches for that address", async () => {
  await call("POST", "/Users", { userName: "carol@acme.test", emails: [{ value: "carol@acme.test", primary: true }] });
  const carol = c.browser();
  await carol.signIn("google", googleUser("g-carol", "carol@acme.test"));
  assert.equal((await roleOf("carol@acme.test"))?.role, "member");
});

test("someone already here with that Microsoft account is linked as soon as the directory lists them", async () => {
  const dan = c.browser();
  await dan.signIn("microsoft", msUser("oid-dan", "dan@acme.test"));
  assert.equal(await roleOf("dan@acme.test"), null);
  await call("POST", "/Users", entraUser("dan@acme.test", "oid-dan"));
  assert.equal((await roleOf("dan@acme.test"))?.role, "member");
});

test("groups set roles, by name or ID, and leaving a group takes the role away", async () => {
  const bobId = (await call("GET", `/Users?filter=${encodeURIComponent('userName eq "bob@acme.test"')}`)).json.Resources[0].id;
  const g = await call("POST", "/Groups", { schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"], displayName: "Urd Approvers", externalId: "grp-approvers", members: [] });
  assert.equal(g.status, 201);
  assert.equal((await call("PATCH", `/Groups/${g.json.id}`, patch({ op: "Add", path: "members", value: [{ value: bobId }] }))).status, 204);
  assert.equal((await roleOf("bob@acme.test"))?.role, "approver");
  const admins = await call("POST", "/Groups", { displayName: "Platform", externalId: "grp-admins", members: [{ value: bobId }] });
  assert.equal((await roleOf("bob@acme.test"))?.role, "admin", "the highest role wins");
  await call("DELETE", `/Groups/${admins.json.id}`);
  assert.equal((await roleOf("bob@acme.test"))?.role, "approver");
  await call("PATCH", `/Groups/${g.json.id}`, patch({ op: "Remove", path: `members[value eq "${bobId}"]` }));
  assert.equal((await roleOf("bob@acme.test"))?.role, "member");
  const listed = await call("GET", `/Groups?filter=${encodeURIComponent('displayName eq "Urd Approvers"')}&excludedAttributes=members`);
  assert.equal(listed.json.totalResults, 1);
  assert.equal(listed.json.Resources[0].members, undefined);
});

test("turning someone off in the directory removes them and stops trusting their machines, at once", async () => {
  const bobId = (await call("GET", `/Users?filter=${encodeURIComponent('userName eq "bob@acme.test"')}`)).json.Resources[0].id;
  // Bob signs in again and adds a machine.
  const bob = c.browser();
  await bob.signIn("microsoft", msUser("oid-bob", "bob@acme.test"));
  await bob.get("/");
  const mac = new FakeMachine(c.url);
  await mac.enroll(tokenFrom((await bob.post("/install/token")).text), "bob-mac");
  assert.equal((await mac.post("/api/v1/heartbeat", { status: { daemon: true } })).status, 200);

  // Entra sends active as a string.
  const off = await call("PATCH", `/Users/${bobId}`, patch({ op: "Replace", path: "active", value: "False" }));
  assert.equal(off.status, 200);
  assert.equal(off.json.active, false);
  assert.equal(await roleOf("bob@acme.test"), null);
  assert.equal((await mac.post("/api/v1/heartbeat", { status: { daemon: true } })).json.revoked, true);
  assert.ok([302, 303].includes((await bob.get("/people")).status), "signed out of the company");
  assert.match((await ada.get("/audit")).text, /turned off in the company&#39;s directory|turned off in the company's directory/);

  // Back on: back in, as a member.
  await call("PATCH", `/Users/${bobId}`, patch({ op: "replace", value: { active: true } }));
  assert.equal((await roleOf("bob@acme.test"))?.role, "member");
  // Deleted: gone again.
  assert.equal((await call("DELETE", `/Users/${bobId}`)).status, 204);
  assert.equal(await roleOf("bob@acme.test"), null);
  assert.equal((await call("GET", `/Users/${bobId}`)).status, 404);
});

test("the directory never removes an owner, and doesn't bring back someone an admin removed", async () => {
  const adaEntry = await call("POST", "/Users", { userName: "ada@acme.test", emails: [{ value: "ada@acme.test" }] });
  await ada.signIn("google", googleUser("g-1", "ada@acme.test"));
  await call("PATCH", `/Users/${adaEntry.json.id}`, patch({ op: "replace", path: "active", value: false }));
  assert.equal((await roleOf("ada@acme.test"))?.role, "owner");
  assert.match((await ada.get("/audit")).text, /directory owner kept/);

  const carolId = (await c.db.query<{ id: string }>("SELECT id FROM users WHERE email = 'carol@acme.test'"))[0]!.id;
  await ada.post(`/members/${carolId}/remove`);
  const carolEntry = (await call("GET", `/Users?filter=${encodeURIComponent('userName eq "carol@acme.test"')}`)).json.Resources[0];
  await call("PUT", `/Users/${carolEntry.id}`, { userName: "carol@acme.test", active: true, displayName: "Carol" });
  assert.equal(await roleOf("carol@acme.test"), null);
});

test("one company's token sees only its own directory", async () => {
  const other = c.browser();
  await other.signIn("google", googleUser("g-9", "olga@other.test"));
  await other.post("/orgs", { name: "Other" });
  const t2 = SCIM_TOKEN.exec((await other.post("/settings/scim-token")).text)![1]!;
  const theirs = await call("GET", "/Users", undefined, t2);
  assert.equal(theirs.json.totalResults, 0);
  const acmeUser = (await call("GET", "/Users")).json.Resources[0].id;
  assert.equal((await call("GET", `/Users/${acmeUser}`, undefined, t2)).status, 404);
  assert.equal((await call("DELETE", `/Users/${acmeUser}`, undefined, t2)).status, 404);
  // A new token replaces the old one.
  const fresh = SCIM_TOKEN.exec((await other.post("/settings/scim-token")).text)![1]!;
  assert.equal((await call("GET", "/Users", undefined, t2)).status, 401);
  assert.equal((await call("GET", "/Users", undefined, fresh)).status, 200);
});
