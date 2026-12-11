# Urd control centre

Private. The part of Urd that companies pay for: one place to see and control Urd across every machine.

- **Companies and people.** Sign in with Google or Microsoft. Roles: owner, admin, approver, viewer, member. Every change is in the company's activity log.
- **Enrolment.** Invite by email; or let people join with their company Google Workspace or Microsoft Entra account, with roles from Entra groups. Each machine joins with a one-time command: `sudo urd enroll <url> <token>`.
- **Machines and health.** Machines check in every minute with requests signed by a key that never leaves the machine. Removing a person or a machine stops it being trusted.

- **Central record.** Machines forward their signed record. Each entry is checked (order, links, fingerprints, signatures) before it's stored, then searchable and exportable across the company.
- **Company policy.** Rules every machine applies as minimums. Each version is signed with the company's own key, which machines pin when they join; a machine's own policy can add to it, never loosen it.

- **Approvals by role.** With `approvals: by: approvers` in the company policy, actions that need a yes go to the company's approvers here instead of the person at the machine. Nobody can approve their own machine's requests. Answers are signed with the company's key and bound to the exact request.

- **Directory sync (SCIM 2.0).** Microsoft Entra ID, Okta, OneLogin or JumpCloud add people, set roles from groups, and take access away when someone leaves: their machines stop being trusted at once. Directory entries are matched to sign-ins by Microsoft account id or a vouched address, never by merging accounts. Owners are never changed by the directory.

Coming next: SAML sign-in.

## Running it

Hosted: see `fly.toml`. A company's own copy: see `docker-compose.yml` and `.env.example`. Both run the same image.

Development: `npm install`, `npm test`. Without `DATABASE_URL` it uses PGlite (Postgres inside Node) in `./.data`.

## Security notes

- Accounts are matched by the provider's stable id (Google `sub`; Microsoft tenant + object id), never by email alone. A Microsoft token's email is only trusted from the company's own tenant.
- Changes in the console must come from its own pages (the browser's `Origin`); cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS.
- Pages escape everything by default (`html` tagged templates); the content security policy allows no inline scripts.
- Company policy keys: one Ed25519 key per company; the private half is encrypted with `KEY_ENCRYPTION_KEY` (AES-256-GCM, bound to the company's id). Set it before the first machine joins.
- Machine requests: Ed25519 signatures over method, path, time and body; times must keep increasing, so nothing can be replayed.
