// The central record: entries are checked like `urd verify` does before they're stored.
// The fixture was written by Urd's own record code, so a change to either side's format fails here.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import { alertUnhealthy } from "../src/machines.js";
import { checkBatch, entryHash, type RecordEntry } from "../src/record.js";
import { FakeMachine, googleUser, linkFrom, startControl, tokenFrom, type Control } from "./helpers.js";

const fixture = JSON.parse(fs.readFileSync(new URL("../../test/fixtures/record-v1.json", import.meta.url), "utf8")) as { publicKey: string; entries: RecordEntry[] };
const key = crypto.createPublicKey(fixture.publicKey);
const fresh = () => ({ acked: 0, hash: null, signed: false, key });
const copy = () => fixture.entries.map((e) => ({ ...e }));

test("Urd's own entries check out", () => {
  assert.equal(checkBatch(copy(), fresh()), null);
  for (const e of fixture.entries) assert.equal(entryHash(e), e.hash);
});

test("a changed, missing, reordered or re-signed entry is caught, with what's wrong", () => {
  const changed = copy();
  changed[1]!.summary = "Nothing to see here";
  assert.match(checkBatch(changed, fresh())!, /Entry 2's contents don't match/);

  const gap = copy();
  gap.splice(2, 1);
  assert.match(checkBatch(gap, fresh())!, /Entry 4 arrived where entry 3 was expected/);

  // Rewritten with fresh fingerprints, so each entry is self-consistent: the signatures give it away.
  const rewritten = copy();
  rewritten[1]!.summary = "Nothing to see here";
  rewritten[1]!.hash = entryHash(rewritten[1]!);
  for (let i = 2; i < rewritten.length; i++) (rewritten[i]!.prev_hash = rewritten[i - 1]!.hash), (rewritten[i]!.hash = entryHash(rewritten[i]!));
  assert.match(checkBatch(rewritten, fresh())!, /Entry 2's signature doesn't match/);

  const unsigned = copy();
  unsigned[3]!.sig = null;
  assert.match(checkBatch(unsigned, fresh())!, /Entry 4 isn't signed, though earlier entries were/);

  const other = crypto.generateKeyPairSync("ed25519").publicKey;
  assert.match(checkBatch(copy(), { ...fresh(), key: other })!, /signature doesn't match/);
});

let c: Control;
let owner: ReturnType<Control["browser"]>;
let member: ReturnType<Control["browser"]>;
let m: FakeMachine;
before(async () => {
  c = await startControl();
  owner = c.browser();
  await owner.signIn("google", googleUser("g-1", "ada@acme.test"));
  await owner.post("/orgs", { name: "Acme" });
  await owner.post("/invites", { email: "bob@acme.test", role: "member" });
  member = c.browser();
  await member.signIn("google", googleUser("g-2", "bob@acme.test"));
  await member.get(`/join/${linkFrom(c.mails.at(-1)!.text)}`);
  m = new FakeMachine(c.url);
  await m.enroll(tokenFrom((await member.post("/install/token")).text), "bob-mac");
});
after(() => c.close());

test("a machine's record is stored once it checks out, and the check-in says where to carry on from", async () => {
  const hb = await m.post("/api/v1/heartbeat", { status: { daemon: true, recordSeq: 6 }, recordKey: fixture.publicKey });
  assert.equal(hb.json.recordFrom, 0);
  const r = await m.post("/api/v1/record", { entries: fixture.entries.slice(0, 4) });
  assert.equal(r.status, 200);
  assert.equal(r.json.acked, 4);
  assert.equal((await m.post("/api/v1/record", { entries: fixture.entries.slice(0, 4) })).json.acked, 4, "a resend is fine");
  assert.equal((await m.post("/api/v1/record", { entries: fixture.entries.slice(4) })).json.acked, 6);
  assert.equal((await m.post("/api/v1/heartbeat", { status: { daemon: true } })).json.recordFrom, 6);
  assert.match((await owner.get("/machines")).text, /6 entries, all checked/);
});

test("the record can be searched and exported across the company; members see only their own machines", async () => {
  const all = (await owner.get("/record")).text;
  assert.match(all, /rm -rf build/);
  assert.match(all, /bob-mac/);
  assert.match((await owner.get("/record?q=" + encodeURIComponent("rm"))).text, /rm -rf build/);
  assert.doesNotMatch((await owner.get("/record?q=" + encodeURIComponent("rm"))).text, /npm test/);
  assert.match((await owner.get("/record?result=blocked")).text, /Nothing matches|Blocked/);
  const csv = await owner.get("/record.csv?q=push");
  assert.equal(csv.status, 200);
  assert.match(csv.text, /^Time,Machine,Person,Entry/);
  assert.match(csv.text, /git push --force origin main/);
  assert.match((await owner.get("/audit")).text, /record exported/);

  // Another member's machine stays out of Bob's view.
  const m2 = new FakeMachine(c.url);
  await m2.enroll(tokenFrom((await owner.post("/install/token")).text), "ada-mac");
  await m2.post("/api/v1/heartbeat", { status: { daemon: true }, recordKey: fixture.publicKey });
  await m2.post("/api/v1/record", { entries: fixture.entries.slice(0, 2) });
  assert.match((await owner.get("/record")).text, /ada-mac/);
  assert.doesNotMatch((await member.get("/record")).text, /ada-mac/);
  assert.doesNotMatch((await member.get("/record.csv")).text, /ada-mac/);
});

test("a record that doesn't check out is refused, shown on the machine, and reported to admins once", async () => {
  const m3 = new FakeMachine(c.url);
  await m3.enroll(tokenFrom((await owner.post("/install/token")).text), "edited-mac");
  await m3.post("/api/v1/heartbeat", { status: { daemon: true }, recordKey: fixture.publicKey });
  const bad = copy();
  bad[0]!.summary = "edited";
  const r = await m3.post("/api/v1/record", { entries: bad });
  assert.equal(r.status, 422);
  assert.equal(r.json.acked, 0);
  assert.match((await owner.get("/machines")).text, /Record: Entry 1&#39;s contents don&#39;t match/);
  assert.match((await owner.get("/record?machine=" + m3.id)).text, /Nothing matches/, "nothing was stored");
  const mails: Array<{ subject: string }> = [];
  await alertUnhealthy(c.db, { publicUrl: c.url } as any, async (x) => void mails.push(x));
  assert.ok(mails.some((x) => /edited-mac's record needs a look/.test(x.subject)));
  mails.length = 0;
  await alertUnhealthy(c.db, { publicUrl: c.url } as any, async (x) => void mails.push(x));
  assert.equal(mails.length, 0, "once");
  // Then the real record goes through, and the problem clears.
  assert.equal((await m3.post("/api/v1/record", { entries: fixture.entries })).json.acked, 6);
  assert.doesNotMatch((await owner.get("/machines")).text, /Record: Entry 1/);
});

test("a new record key starts a new record from entry 1, kept apart, and is flagged", async () => {
  const other = crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "pem", type: "spki" }).toString();
  const hb = await m.post("/api/v1/heartbeat", { status: { daemon: true }, recordKey: other });
  assert.equal(hb.json.recordFrom, 0);
  assert.match((await owner.get("/machines")).text, /started a new record/);
  assert.match((await owner.get("/audit")).text, /record restarted/);
  const n = (await c.db.query<{ n: number }>("SELECT count(*)::int AS n FROM record_entries WHERE machine_id = $1", [m.id]))[0]!.n;
  assert.equal(n, 6, "the earlier record is kept as it was");
});
