// Test helpers: a control centre on a random port, stand-in Google and Microsoft that issue real
// signed tokens, a browser with a cookie jar, and a machine with its own key.
import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import { createApp } from "../src/app.js";
import type { Config } from "../src/config.js";
import { openDb, type Db } from "../src/db.js";
import { serve } from "../src/http.js";
import { signingText } from "../src/machines.js";
import { migrate } from "../src/schema.js";

export const TENANT = "11111111-2222-3333-4444-555555555555";
export const OTHER_TENANT = "99999999-8888-7777-6666-555555555555";

/** A stand-in identity provider. Each code is a set of claims to put in the ID token. */
export async function fakeProvider() {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256", use: "sig" };
  const codes = new Map<string, { claims: Record<string, unknown>; nonce: string | null }>();
  let audience = "";
  const server = http.createServer(async (req, res) => {
    if (req.url === "/jwks") return res.end(JSON.stringify({ keys: [jwk] }));
    if (req.url === "/token") {
      let body = "";
      for await (const c of req) body += c;
      const p = new URLSearchParams(body);
      const c = codes.get(p.get("code") ?? "");
      if (!c || !p.get("code_verifier")) return (res.statusCode = 400), res.end(JSON.stringify({ error: "invalid_grant" }));
      const token = await new SignJWT({ nonce: c.nonce, ...c.claims })
        .setProtectedHeader({ alg: "RS256", kid: "k1" })
        .setIssuedAt()
        .setExpirationTime("10m")
        .setAudience((c.claims.aud as string) ?? audience)
        .sign(privateKey);
      return res.end(JSON.stringify({ id_token: token }));
    }
    res.statusCode = 404;
    res.end();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    base,
    setAudience: (a: string) => (audience = a),
    /** Make a code that signs in with these claims; the nonce comes from the sign-in request. */
    code(claims: Record<string, unknown>, nonce: string | null): string {
      const c = crypto.randomBytes(8).toString("hex");
      codes.set(c, { claims, nonce });
      return c;
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

export async function startControl(over: Partial<Config> = {}) {
  const google = await fakeProvider();
  const microsoft = await fakeProvider();
  const db = await openDb("pglite:memory");
  await migrate(db);
  const mails: Array<{ to: string; subject: string; text: string }> = [];
  const port = await freePort();
  const cfg: Config = {
    publicUrl: `http://127.0.0.1:${port}`,
    port,
    databaseUrl: "pglite:memory",
    providers: {
      google: { clientId: "google-client", clientSecret: "s", authUrl: `${google.base}/authorize`, tokenUrl: `${google.base}/token`, jwksUrl: `${google.base}/jwks`, issuer: "https://accounts.google.com" },
      microsoft: { clientId: "ms-client", clientSecret: "s", authUrl: `${microsoft.base}/authorize`, tokenUrl: `${microsoft.base}/token`, jwksUrl: `${microsoft.base}/jwks`, issuer: "https://login.microsoftonline.com/{tid}/v2.0" },
    },
    mailFrom: "test",
    openSignup: true,
    ...over,
  };
  google.setAudience("google-client");
  microsoft.setAudience("ms-client");
  const app = createApp(cfg, db, async (m) => void mails.push(m));
  const server = serve(app.router, { onError: (e) => console.error(e) });
  await new Promise<void>((r) => server.listen(port, "127.0.0.1", r));
  return {
    url: cfg.publicUrl,
    db,
    mails,
    google,
    microsoft,
    browser: () => new Browser(cfg.publicUrl, { google, microsoft }),
    close: async () => {
      await new Promise<void>((r) => server.close(() => r()));
      await google.close();
      await microsoft.close();
      await db.close();
    },
  };
}

function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = http.createServer().listen(0, "127.0.0.1", () => {
      const p = (s.address() as AddressInfo).port;
      s.close(() => resolve(p));
    });
  });
}

export const googleUser = (sub: string, email: string, extra: Record<string, unknown> = {}) => ({ iss: "https://accounts.google.com", sub, email, email_verified: true, name: email.split("@")[0], ...extra });
export const msUser = (oid: string, email: string, tid = TENANT, extra: Record<string, unknown> = {}) => ({ iss: `https://login.microsoftonline.com/${tid}/v2.0`, tid, oid, email, preferred_username: email, name: email.split("@")[0], ...extra });

/** A browser: follows nothing on its own, keeps cookies, sends Origin with form posts like real ones do. */
export class Browser {
  cookies = new Map<string, string>();
  constructor(
    readonly base: string,
    private idps: { google: Awaited<ReturnType<typeof fakeProvider>>; microsoft: Awaited<ReturnType<typeof fakeProvider>> },
  ) {}

  async req(method: string, path: string, body?: Record<string, string> | string, headers: Record<string, string> = {}) {
    const h: Record<string, string> = { cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "), ...headers };
    let payload: string | undefined;
    if (body !== undefined) {
      payload = typeof body === "string" ? body : new URLSearchParams(body).toString();
      h["content-type"] ??= "application/x-www-form-urlencoded";
      if (!("origin" in headers)) h.origin = new URL(this.base).origin;
    }
    if (headers.origin === "") delete h.origin;
    const r = await fetch(this.base + path, { method, headers: h, body: payload, redirect: "manual" });
    for (const c of r.headers.getSetCookie()) {
      const [kv] = c.split(";");
      const [k, v] = kv!.split("=");
      if (/Max-Age=0/.test(c)) this.cookies.delete(k!);
      else this.cookies.set(k!, v!);
    }
    return { status: r.status, location: r.headers.get("location"), text: await r.text() };
  }
  get(path: string) {
    return this.req("GET", path);
  }
  post(path: string, body: Record<string, string> = {}, headers: Record<string, string> = {}) {
    return this.req("POST", path, body, headers);
  }

  /** Sign in with a provider as these claims. Returns where the control centre sent us. */
  async signIn(provider: "google" | "microsoft", claims: Record<string, unknown>, next = "/") {
    const start = await this.get(`/login/${provider}?next=${encodeURIComponent(next)}`);
    const u = new URL(start.location!);
    const code = this.idps[provider].code(claims, u.searchParams.get("nonce"));
    return this.get(`/auth/${provider}?code=${code}&state=${u.searchParams.get("state")}`);
  }
}

/** A machine with its own key, which signs its requests. */
export class FakeMachine {
  keys = crypto.generateKeyPairSync("ed25519");
  id = "";
  lastTime = 0;
  constructor(readonly base: string) {}
  get publicKey() {
    return this.keys.publicKey.export({ format: "der", type: "spki" }).toString("base64");
  }
  async enroll(token: string, hostname = "dev-mac") {
    const r = await fetch(this.base + "/api/v1/enroll", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ token, publicKey: this.publicKey, hostname, os: "macOS 15", urdVersion: "0.15.0" }) });
    const j = (await r.json()) as any;
    if (r.ok) this.id = j.machineId;
    return { status: r.status, json: j };
  }
  signed(path: string, body: unknown, opts: { time?: number; key?: crypto.KeyObject } = {}) {
    const text = JSON.stringify(body);
    const time = String(opts.time ?? Math.max(Date.now(), this.lastTime + 1));
    this.lastTime = Number(time);
    const sig = crypto.sign(null, Buffer.from(signingText("POST", path, time, text)), opts.key ?? this.keys.privateKey).toString("base64");
    return { headers: { "content-type": "application/json", "x-urd-machine": this.id, "x-urd-time": time, "x-urd-signature": sig }, body: text };
  }
  async post(path: string, body: unknown, opts: { time?: number; key?: crypto.KeyObject } = {}) {
    const s = this.signed(path, body, opts);
    const r = await fetch(this.base + path, { method: "POST", headers: s.headers, body: s.body });
    return { status: r.status, json: (await r.json()) as any, sent: s };
  }
}

export const tokenFrom = (html: string) => /sudo urd enroll \S+ (urd_enroll_[\w-]+)/.exec(html)?.[1] ?? "";
export const linkFrom = (text: string) => /\/join\/([\w-]+)/.exec(text)?.[1] ?? "";
export type Control = Awaited<ReturnType<typeof startControl>>;
export type { Db };
