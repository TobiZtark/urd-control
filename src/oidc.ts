/**
 * Signing in with Google or Microsoft (OpenID Connect: authorisation code with PKCE).
 *
 * Accounts are matched by the provider's stable id: Google's `sub`, Microsoft's tenant and object
 * ids. Never by email alone. A Microsoft token's `email` can be set by whoever runs the tenant,
 * so it is only trusted as an address when the token comes from the company's own tenant.
 */
import crypto from "node:crypto";
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import type { ProviderConfig } from "./config.js";

export type ProviderName = "google" | "microsoft";

export interface SignedIn {
  provider: ProviderName;
  /** Microsoft's tenant id; empty for Google. */
  tenant: string;
  subject: string;
  /** The address to show. Check `emailVerified` before matching it to anything. */
  email: string;
  emailVerified: boolean;
  name: string;
  /** Google Workspace domain (hd), when the account belongs to one. */
  workspaceDomain?: string;
  /** Microsoft Entra group ids, when the app is set up to include them. */
  groups?: string[];
  /** Too many groups to fit in the token: they weren't sent. */
  groupsOverage?: boolean;
}

const b64url = (b: Buffer) => b.toString("base64url");
export const randomToken = (bytes = 32) => b64url(crypto.randomBytes(bytes));

/** The address to send someone to, and what to keep until they come back. */
export function startSignIn(p: ProviderConfig, redirectUri: string): { url: string; state: string; verifier: string; nonce: string } {
  const state = randomToken();
  const nonce = randomToken();
  const verifier = randomToken(48);
  const challenge = b64url(crypto.createHash("sha256").update(verifier).digest());
  const u = new URL(p.authUrl);
  u.search = new URLSearchParams({
    client_id: p.clientId,
    response_type: "code",
    redirect_uri: redirectUri,
    scope: "openid email profile",
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
    prompt: "select_account",
  }).toString();
  return { url: u.toString(), state, verifier, nonce };
}

const jwks = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
const keysFor = (url: string) => {
  let k = jwks.get(url);
  if (!k) jwks.set(url, (k = createRemoteJWKSet(new URL(url))));
  return k;
};

/** Exchange the code for tokens and check the ID token: signature, issuer, audience, nonce, expiry. */
export async function finishSignIn(
  name: ProviderName,
  p: ProviderConfig,
  redirectUri: string,
  code: string,
  verifier: string,
  nonce: string,
): Promise<SignedIn> {
  const res = await fetch(p.tokenUrl, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: redirectUri, client_id: p.clientId, client_secret: p.clientSecret, code_verifier: verifier }),
    signal: AbortSignal.timeout(15_000),
  });
  const body = (await res.json().catch(() => ({}))) as { id_token?: string; error?: string; error_description?: string };
  if (!res.ok || !body.id_token) throw new Error(`sign-in failed: ${body.error_description ?? body.error ?? res.status}`);

  const { payload } = await jwtVerify(body.id_token, keysFor(p.jwksUrl), { audience: p.clientId, clockTolerance: 60 });
  if (payload.nonce !== nonce) throw new Error("sign-in failed: the reply doesn't match this sign-in");
  return name === "google" ? googleIdentity(payload, p) : microsoftIdentity(payload, p);
}

function googleIdentity(c: JWTPayload, p: ProviderConfig): SignedIn {
  if (c.iss !== p.issuer && c.iss !== p.issuer.replace(/^https:\/\//, "")) throw new Error("sign-in failed: wrong issuer");
  if (typeof c.sub !== "string") throw new Error("sign-in failed: no account id");
  return {
    provider: "google",
    tenant: "",
    subject: c.sub,
    email: String(c.email ?? ""),
    emailVerified: c.email_verified === true,
    name: String(c.name ?? c.email ?? ""),
    workspaceDomain: typeof c.hd === "string" ? c.hd : undefined,
  };
}

function microsoftIdentity(c: JWTPayload, p: ProviderConfig): SignedIn {
  const tid = c.tid;
  if (typeof tid !== "string" || !/^[0-9a-f-]{36}$/i.test(tid)) throw new Error("sign-in failed: no tenant");
  // With a multi-tenant app the issuer differs per tenant: it must name the same tenant as the token.
  if (c.iss !== p.issuer.replace("{tid}", tid)) throw new Error("sign-in failed: wrong issuer");
  if (typeof c.oid !== "string") throw new Error("sign-in failed: no account id");
  // Personal Microsoft accounts all share one tenant; this is for work and school accounts.
  if (tid === "9188040d-6c67-4c5b-b112-36a304b66dad") throw new Error("Sign in with a work or school Microsoft account, not a personal one");
  const names = c._claim_names as Record<string, unknown> | undefined;
  return {
    provider: "microsoft",
    tenant: tid,
    subject: c.oid,
    email: String(c.email ?? c.preferred_username ?? ""),
    // Only trusted where the company has said which tenant is theirs (see orgs.ts).
    emailVerified: false,
    name: String(c.name ?? c.preferred_username ?? ""),
    groups: Array.isArray(c.groups) ? (c.groups as unknown[]).map(String) : undefined,
    groupsOverage: !!names?.groups,
  };
}
