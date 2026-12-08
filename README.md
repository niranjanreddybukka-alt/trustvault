# TrustVault

Secure document sharing where the wrong person genuinely cannot reach a file, every access
is provable, and revoking access stops it immediately.

- **Live app:** https://trustvault-dnnk.onrender.com (Render free tier: the first request after it has been idle takes ~50 s to wake up)
- **Threat model and the tests that prove it:** [THREATS.md](THREATS.md)
- **How AI was used, and where it was wrong:** [PROMPTS.md](PROMPTS.md)

## What it does

| Feature | Where |
|---|---|
| Sign up / log in (server-side sessions, scrypt passwords, show/hide password) | `src/routes/auth.js`, `src/lib/sessions.js` |
| Forgot password → emailed single-use link; change password in Account | `/forgot`, `/reset/:token`, `/account` (`src/lib/resets.js`, `src/lib/mailer.js`) |
| Upload: private by default | `POST /documents` |
| Share with a user at **view** or **download** | `POST /documents/:id/shares` |
| View (rendered in the page) / download (attachment) | `/documents/:id/view`, `/documents/:id/download` |
| Revoke: takes effect on the next request | `POST /documents/:id/shares/:userId/revoke` |
| Append-only, hash-chained audit trail | `src/lib/audit.js`, `/audit`, `/documents/:id/audit` |
| My documents + shared with me | `/documents` |

## How the guarantees are met

- **G1 server-side authorisation:** every document route calls the one function
  `resolveAccess()` (`src/lib/authz.js`) using the session's user. Refusals look like 404s.
- **G2 immediate revocation:** a grant is a DB row; revoke deletes it. There are no tokens or
  signed URLs, and nothing is cached. Reads lock the grant row `FOR SHARE`, so revoke waits for
  in-flight reads.
- **G3 levels:** `can(level, action)` is the only permission table. "View" never sends the
  browser a file to save.
- **G4 owner-only control:** share, revoke, delete and audit need `manage` (owner or admin).
- **G5 tamper-evident audit:** each action and its entry are written in one transaction.
  Postgres triggers block UPDATE/DELETE/TRUNCATE. A SHA-256 hash chain detects edits made
  behind the app's back (`npm run verify-audit`).

## Run locally

Needs Node 20+ and PostgreSQL 13+.

```bash
createdb trustvault && createdb trustvault_test
npm install
npm start            # migrates, then serves on http://localhost:3000
npm test             # 58 tests against trustvault_test (wiped each run)
```

Make an admin (the account must already exist): `npm run make-admin -- you@example.com`.

Smoke-test a deployed instance (two fresh accounts attack each other: G1–G5 + CSRF, 32 checks,
exits non-zero on any failure): `npm run smoke -- https://trustvault-dnnk.onrender.com`.

## Deploy (Render)

1. Push this repo to GitHub (private until the deadline).
2. In Render, go to **New → Blueprint** and select the repo. `render.yaml` creates the web
   service and a Postgres database.
3. For password-reset emails, set `BREVO_API_KEY` and `MAIL_FROM` (a sender address verified in
   Brevo) in the service's environment. Without them everything else works, but reset emails
   are not sent.
4. Open the URL and sign up. Then set `BOOTSTRAP_ADMIN_EMAIL` to your email in the service's
   environment, which redeploys and promotes that account.

## Layout

```
migrations/      numbered SQL, applied once each (scripts/migrate.js)
src/lib/         authz, audit chain, sessions, passwords, csrf, html escaping
src/routes/      auth, documents, audit
src/public/      css + PDF viewer
test/            one file per guarantee (g1…g5)
```
