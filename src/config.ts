/** Settings, from environment variables. Hosted and self-run control centres differ only here. */
export interface ProviderConfig {
  clientId: string;
  clientSecret: string;
  authUrl: string;
  tokenUrl: string;
  jwksUrl: string;
  /** Google: the issuer. Microsoft: a template with {tid}, checked against each token's tenant. */
  issuer: string;
}

export interface Config {
  /** Where people reach the control centre, e.g. https://control.urd.dev */
  publicUrl: string;
  port: number;
  /** postgres://… or pglite:/folder (pglite:memory for tests) */
  databaseUrl: string;
  providers: { google?: ProviderConfig; microsoft?: ProviderConfig };
  /** Sending email: Resend's API key, or nothing to print emails to the log (for trying it out). */
  resendApiKey?: string;
  mailFrom: string;
  /** Encrypts each company's policy-signing key at rest (32 bytes, base64). */
  keyEncryptionKey?: string;
  /** Self-run: anyone who signs in may create a company only if this is on (hosted: on). */
  openSignup: boolean;
  /** Tests only, never from the environment: accept webhooks on 127.0.0.1. */
  localWebhooksForTests?: boolean;
}

export function configFromEnv(env = process.env): Config {
  const google: ProviderConfig | undefined = env.GOOGLE_CLIENT_ID
    ? {
        clientId: env.GOOGLE_CLIENT_ID,
        clientSecret: env.GOOGLE_CLIENT_SECRET ?? "",
        authUrl: env.GOOGLE_AUTH_URL ?? "https://accounts.google.com/o/oauth2/v2/auth",
        tokenUrl: env.GOOGLE_TOKEN_URL ?? "https://oauth2.googleapis.com/token",
        jwksUrl: env.GOOGLE_JWKS_URL ?? "https://www.googleapis.com/oauth2/v3/certs",
        issuer: env.GOOGLE_ISSUER ?? "https://accounts.google.com",
      }
    : undefined;
  const microsoft: ProviderConfig | undefined = env.MICROSOFT_CLIENT_ID
    ? {
        clientId: env.MICROSOFT_CLIENT_ID,
        clientSecret: env.MICROSOFT_CLIENT_SECRET ?? "",
        // Work and school accounts from any company; each company limits it to its own tenant.
        authUrl: env.MICROSOFT_AUTH_URL ?? "https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize",
        tokenUrl: env.MICROSOFT_TOKEN_URL ?? "https://login.microsoftonline.com/organizations/oauth2/v2.0/token",
        jwksUrl: env.MICROSOFT_JWKS_URL ?? "https://login.microsoftonline.com/common/discovery/v2.0/keys",
        issuer: env.MICROSOFT_ISSUER ?? "https://login.microsoftonline.com/{tid}/v2.0",
      }
    : undefined;
  return {
    publicUrl: (env.PUBLIC_URL ?? `http://localhost:${env.PORT ?? 8080}`).replace(/\/$/, ""),
    port: Number(env.PORT ?? 8080),
    databaseUrl: env.DATABASE_URL ?? "pglite:./.data",
    providers: { google, microsoft },
    resendApiKey: env.RESEND_API_KEY,
    mailFrom: env.MAIL_FROM ?? "Urd <no-reply@localhost>",
    keyEncryptionKey: env.KEY_ENCRYPTION_KEY,
    openSignup: env.OPEN_SIGNUP !== "0",
  };
}
