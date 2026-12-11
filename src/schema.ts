/**
 * The database schema, as numbered steps. Each runs once, in order, and the number reached is
 * stored, so upgrading a control centre (hosted or a company's own) is just starting the new version.
 */
import type { Db } from "./db.js";

const STEPS: string[] = [
  // 1: companies, people, sign-in, enrolment, machines, audit
  `
  CREATE TABLE organizations (
    id text PRIMARY KEY,
    name text NOT NULL,
    slug text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- domains, Entra tenant, self-enrolment, group-to-role mapping
    settings jsonb NOT NULL DEFAULT '{}'
  );
  CREATE TABLE users (
    id text PRIMARY KEY,
    email text NOT NULL,
    name text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
  );
  CREATE INDEX users_email ON users (lower(email));
  -- A sign-in account. Matched by the provider's stable id, never by email alone.
  CREATE TABLE identities (
    provider text NOT NULL,
    tenant text NOT NULL DEFAULT '',
    subject text NOT NULL,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, tenant, subject)
  );
  CREATE TABLE memberships (
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role text NOT NULL CHECK (role IN ('owner', 'admin', 'approver', 'viewer', 'member')),
    source text NOT NULL DEFAULT 'invite',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
  );
  CREATE TABLE sessions (
    id_hash text PRIMARY KEY,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_id text REFERENCES organizations(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    -- How they signed in (tenant, Workspace domain, groups), for joining and enrolling
    signin jsonb
  );
  CREATE TABLE login_states (
    state text PRIMARY KEY,
    provider text NOT NULL,
    verifier text NOT NULL,
    nonce text NOT NULL,
    next text NOT NULL DEFAULT '/',
    created_at timestamptz NOT NULL DEFAULT now()
  );
  CREATE TABLE invites (
    id text PRIMARY KEY,
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email text NOT NULL,
    role text NOT NULL,
    token_hash text NOT NULL UNIQUE,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    accepted_at timestamptz,
    accepted_by text
  );
  CREATE TABLE enroll_tokens (
    token_hash text PRIMARY KEY,
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    machine_id text
  );
  CREATE TABLE machines (
    id text PRIMARY KEY,
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id text REFERENCES users(id) ON DELETE SET NULL,
    hostname text NOT NULL,
    os text NOT NULL DEFAULT '',
    urd_version text NOT NULL DEFAULT '',
    public_key text NOT NULL,
    enrolled_at timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz,
    status jsonb NOT NULL DEFAULT '{}',
    revoked_at timestamptz,
    -- The time on its last signed request: each must be later, so none can be replayed
    last_signed bigint NOT NULL DEFAULT 0
  );
  CREATE INDEX machines_org ON machines (org_id);
  CREATE TABLE audit (
    id bigserial PRIMARY KEY,
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    at timestamptz NOT NULL DEFAULT now(),
    actor text NOT NULL,
    action text NOT NULL,
    detail jsonb NOT NULL DEFAULT '{}'
  );
  CREATE INDEX audit_org ON audit (org_id, id DESC);
  `,
  // 2: telling admins once when a machine goes quiet or Urd stops on it
  `
  ALTER TABLE machines ADD COLUMN alerted_at timestamptz;
  `,
  // 3: the central record. Each machine's entries, checked link by link and signature by signature.
  `
  ALTER TABLE machines ADD COLUMN record_key text;
  ALTER TABLE machines ADD COLUMN record_generation integer NOT NULL DEFAULT 1;
  ALTER TABLE machines ADD COLUMN record_acked bigint NOT NULL DEFAULT 0;
  ALTER TABLE machines ADD COLUMN record_hash text;
  ALTER TABLE machines ADD COLUMN record_signed boolean NOT NULL DEFAULT false;
  ALTER TABLE machines ADD COLUMN record_problem text;
  ALTER TABLE machines ADD COLUMN record_alerted boolean NOT NULL DEFAULT false;
  CREATE TABLE record_entries (
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    machine_id text NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    generation integer NOT NULL,
    seq bigint NOT NULL,
    ts timestamptz NOT NULL,
    agent text NOT NULL,
    session_id text,
    cwd text,
    tool text NOT NULL,
    input text NOT NULL,
    tier text NOT NULL,
    decision text NOT NULL,
    rules text NOT NULL,
    summary text NOT NULL,
    prev_hash text NOT NULL,
    hash text NOT NULL,
    sig text,
    received_at timestamptz NOT NULL DEFAULT now(),
    tsv tsvector GENERATED ALWAYS AS (to_tsvector('simple', tool || ' ' || agent || ' ' || coalesce(cwd, '') || ' ' || summary || ' ' || input)) STORED,
    PRIMARY KEY (machine_id, generation, seq)
  );
  CREATE INDEX record_org_ts ON record_entries (org_id, ts DESC);
  CREATE INDEX record_tsv ON record_entries USING gin (tsv);
  `,
  // 4: company policy. Each version signed with the company's own key; machines apply it as minimums.
  `
  ALTER TABLE organizations ADD COLUMN policy_key_pub text;
  ALTER TABLE organizations ADD COLUMN policy_key_priv text;
  CREATE TABLE company_policies (
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    version integer NOT NULL,
    yaml text NOT NULL,
    note text NOT NULL DEFAULT '',
    published_by text NOT NULL,
    published_at timestamptz NOT NULL,
    doc text NOT NULL,
    sig text NOT NULL,
    PRIMARY KEY (org_id, version)
  );
  `,
  // 5: approvals by role. A machine asks; one of the company's approvers answers; the answer is signed.
  `
  CREATE TABLE approval_requests (
    id text PRIMARY KEY,
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    machine_id text NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    seq bigint NOT NULL,
    request jsonb NOT NULL,
    request_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'allow', 'deny', 'expired')),
    answered_by text,
    answered_at timestamptz,
    note text,
    doc text,
    sig text
  );
  CREATE INDEX approvals_waiting ON approval_requests (org_id, status, expires_at);
  `,
  // 6: directory sync (SCIM). The company's directory says who's in and which groups they're in.
  `
  CREATE TABLE scim_tokens (
    org_id text PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    token_hash text NOT NULL UNIQUE,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz
  );
  CREATE TABLE scim_users (
    id text PRIMARY KEY,
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    external_id text,
    user_name text NOT NULL,
    email text NOT NULL DEFAULT '',
    display_name text NOT NULL DEFAULT '',
    given_name text NOT NULL DEFAULT '',
    family_name text NOT NULL DEFAULT '',
    active boolean NOT NULL DEFAULT true,
    -- The person here, once their sign-in has been matched to this directory entry.
    user_id text REFERENCES users(id) ON DELETE SET NULL,
    -- An admin removed them here by hand: the directory doesn't bring them back.
    excluded boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
  );
  CREATE UNIQUE INDEX scim_users_name ON scim_users (org_id, lower(user_name));
  CREATE TABLE scim_groups (
    id text PRIMARY KEY,
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    external_id text,
    display_name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
  );
  CREATE TABLE scim_members (
    group_id text NOT NULL REFERENCES scim_groups(id) ON DELETE CASCADE,
    scim_user_id text NOT NULL REFERENCES scim_users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, scim_user_id)
  );
  `,
  // 7: alerts in Slack or Teams. The webhook address is a secret, so it's kept encrypted.
  `
  CREATE TABLE alert_channels (
    org_id text NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('slack', 'teams')),
    url_sealed text NOT NULL,
    added_by text NOT NULL,
    added_at timestamptz NOT NULL DEFAULT now(),
    last_error text,
    PRIMARY KEY (org_id, kind)
  );
  `,
  // 8: cloud machines and servers. One enrolment token for many machines, for images and startup scripts.
  `
  ALTER TABLE enroll_tokens ADD COLUMN uses_left integer;
  ALTER TABLE enroll_tokens ADD COLUMN label text;
  ALTER TABLE enroll_tokens ADD COLUMN revoked_at timestamptz;
  ALTER TABLE enroll_tokens ADD COLUMN id text;
  ALTER TABLE machines ADD COLUMN kind text NOT NULL DEFAULT 'person';
  ALTER TABLE machines ADD COLUMN label text;
  `,
];

export async function migrate(db: Db): Promise<number> {
  await db.exec("CREATE TABLE IF NOT EXISTS schema_version (version integer NOT NULL)");
  const rows = await db.query<{ version: number }>("SELECT version FROM schema_version");
  let at = rows[0]?.version ?? 0;
  if (!rows.length) await db.query("INSERT INTO schema_version (version) VALUES (0)");
  for (let i = at; i < STEPS.length; i++) {
    await db.tx(async (t) => {
      await t.exec(STEPS[i]!);
      await t.query("UPDATE schema_version SET version = $1", [i + 1]);
    });
    at = i + 1;
  }
  return at;
}
