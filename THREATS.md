# THREATS.md — how TrustVault can be attacked, and what stops it

Every defence below has a test that tries the attack against the real HTTP app and a real
Postgres database (`npm test`). Test files are named after the guarantee they prove:
`test/g1-unauthorised.test.js` … `test/g5-audit.test.js`.

## Design in one paragraph

There is **one** authorisation function, `resolveAccess()` in `src/lib/authz.js`. Every route that
touches a document calls it with the **session's** user (never a user id from the request) and
the document id from the URL, and gets back `owner | admin | download | view | null`. A second
function, `can(level, action)`, is the only place permission levels are defined. Grants live in
one `shares` row per (document, user); revoking **deletes** that row. Nothing is cached: no
signed URLs, no share tokens, no JWTs. Every request goes back to the database, so a revoke
takes effect on the very next request. Every action and its audit entry are written in **the
same transaction**, so one never happens without the other.

---

## G1 — Reaching a document you were never given

| # | Attack | Defence | Test |
|---|---|---|---|
| 1.1 | Change the id in `/documents/<id>`, `/view`, `/raw`, `/download` or `/audit` to someone else's | `resolveAccess()` on every route; no grant means 404 | `g1` "a new upload is private…" |
| 1.2 | Guess ids | Ids are random UUIDv4 (122 bits), but guessing doesn't matter: a correct id with no grant is still refused | `g1` "guessed, malformed and injection-style ids…" |
| 1.3 | Tell "exists" apart from "not yours" | A refusal is **identical** to "not found" (404, same page), so ids can't be probed | `g1` same test |
| 1.4 | SQL injection through the id or form fields | All SQL is parameterised (`$1`); ids are also checked against a UUID regex before any query | `g1` "…injection-style ids…" |
| 1.5 | Call the endpoints directly (curl/Postman), skipping the UI | The UI holds no security logic; hidden buttons are cosmetic. The same server check runs whatever the client | every test drives raw HTTP |
| 1.6 | No session / forged cookie | Cookie is a random 256-bit token; the server stores only its SHA-256 and looks it up on every request; unknown means anonymous, sent to `/login` | `g1` "anonymous requests…", "forged or stale session cookie…" |
| 1.7 | Steal the session cookie with XSS | `HttpOnly` cookie; all page output is auto-escaped (`src/lib/html.js`); CSP `script-src 'self'` + `script-src-attr 'none'`: only our own static files run (show/hide password, upload box, PDF viewer), never inline scripts or `on…=` handlers, so injected markup can't execute | `g1` cookie flags; `g3` "filename with markup is escaped" |
| 1.8 | Upload an HTML/SVG file that runs script on our origin (stored XSS) | Never rendered: those types have no preview; downloads are `application/octet-stream` + `attachment` + `nosniff` + CSP `sandbox` | `g3` "HTML/SVG uploads are never rendered inline" |
| 1.9 | CSRF: trick a logged-in owner's browser into sharing a file with the attacker | `SameSite=Lax` cookie, a per-session CSRF token on every state change (constant-time compare), and an `Origin` check | `g1` "…without the CSRF token…", "cross-site POST (foreign Origin)…" |
| 1.10 | Send a **multipart** body to a non-upload route so the token is never parsed | Multipart is only accepted on `POST /documents`, which checks the token after parsing; anywhere else it gets 415 | `g1` "a multipart body cannot be used to slip past…" |
| 1.11 | Access to doc A leaks into doc B | Grants are keyed on (document, user); there are no folder or owner-wide grants | `g1` "access to one document does not leak…" |
| 1.12 | Read someone's documents through the audit page | Non-admins see only entries on documents they own, plus their own actions. A **denied** entry never stores the document name, so a prober can't learn names from their own log | `g1` "a refused attempt is recorded as denied, without leaking…"; `g5` "owners see their documents' trail…" |
| 1.13 | Password guessing | scrypt hashes; 20 attempts per 15 min per IP on `/login` and `/signup`; the same message and timing for "no such user" and "wrong password" | (rate limit is config; timing via `burnPasswordCheck`) |
| 1.14 | Session fixation | A **new** token is minted at every login; any planted cookie is ignored | design (`createSession` at login) |
| 1.15 | A browser or proxy caches a document page | `Cache-Control: no-store` on every authenticated response and every file | `g2` "responses are never cacheable…" |

## G2 — Revoke means revoked, immediately

| # | Attack | Defence | Test |
|---|---|---|---|
| 2.1 | Keep using a still-logged-in session after revoke | The permission is re-read from the DB on **every** request; revoke deletes the row | `g2` "after revoke, the same logged-in session loses every path at once" |
| 2.2 | Reuse a link or id that worked a minute ago | There are no bearer links or share tokens to outlive the grant. A URL only identifies the document; the grant is checked at request time | `g2` "a download URL copied before revoke is dead after it" |
| 2.3 | Race: start downloads just before revoke lands | View/download take `SELECT … FOR SHARE` on the grant row inside their transaction; revoke's `DELETE` waits for them. **Once revoke returns, no request that passed the check is still running**, and every later request fails | `g2` "revoke racing with many in-flight downloads…" (20 parallel) |
| 2.4 | Replay a cached copy | `no-store` on every file and page | `g2` "never cacheable" |
| 2.5 | The PDF viewer's background byte fetch | `/raw` goes through the same check and audit as everything else | `g2` "PDF raw bytes … refused right after revoke" |
| 2.6 | Delete the document, but grants linger | `ON DELETE CASCADE` from documents to shares | `g2` "deleting the document kills every grant too" |

## G3 — Permission levels are enforced

| # | Attack | Defence | Test |
|---|---|---|---|
| 3.1 | A view-only user calls `/download` directly | `can(level, 'download')` is false for `view`; 404 | `g3` "view-only user can view … download endpoint refuses them" |
| 3.2 | A view-only user's "View" turns into a file download | **Found during testing**: an inline PDF under CSP `sandbox` made the browser *save* the file. Now `/view` is an HTML page: text is rendered into it, images go in `<img>`, PDFs are drawn on `<canvas>` by PDF.js. `/raw` redirects direct visits back to the viewer | `g3` "PDF view: viewer page + raw bytes…" |
| 3.3 | Grantee shares, revokes or deletes | Only `owner`/`admin` have `manage` | `g3` "grantees … cannot share, revoke or delete" |
| 3.4 | Downgrade not applied | Level is read per request | `g3` "downgrading download → view…" |
| 3.5 | Tamper with the `permission` form value | Server whitelist `view`/`download`, plus a DB `CHECK` constraint | `g3` "an invalid permission value is rejected" |

## G4 — Owners only

| # | Attack | Defence | Test |
|---|---|---|---|
| 4.1 | POST share/revoke/delete naming someone else's document id | `manage` check on the server; refused with 404 and nothing changes | `g4` "a stranger naming someone else's document id…" |
| 4.2 | Share a document to yourself | Same check: you must already own or administer it | `g4` "cannot grant themselves access…" |
| 4.3 | Set `owner_id` in the upload form | `owner_id` always comes from the session | `g4` "upload ignores any owner_id…" |
| 4.4 | Become admin by signing up | No signup path sets a role. Admin is granted only by `npm run make-admin` or `BOOTSTRAP_ADMIN_EMAIL`, which only promotes **existing** accounts. Both are audited (`role.grant`) | `g4` "signing up cannot make you an admin" |
| 4.5 | Admin abuse goes unnoticed | Admin actions are logged with "as admin" | `g4` "an admin can share, revoke and delete … audited as admin" |
| 4.6 | Admin who also holds a share gets downgraded | **Found in review**: `resolveAccess` checked shares before the admin role. It now checks the role first | covered by `g4` admin test |

## G5 — The audit trail is complete and tamper-evident

| # | Attack | Defence | Test |
|---|---|---|---|
| 5.1 | An action without a log entry (gap) | The action and the `appendAudit()` call share one DB transaction; if either fails, both roll back | `g5` "… each write exactly one entry…" |
| 5.2 | Failed attempts not logged | Denied access and failed logins are logged with `outcome = denied/failure` | `g5` "login success and failure…"; `g1` denied entry |
| 5.3 | Edit or delete entries through the app | No route writes to `audit_log` except `appendAudit` (INSERT only). `POST/PUT/PATCH/DELETE /audit` return 404 | `g5` "the app exposes no way to change the trail" |
| 5.4 | Edit or delete entries with SQL, using the app's DB user | Postgres triggers reject `UPDATE`, `DELETE` and `TRUNCATE` on `audit_log` | `g5` "the database itself refuses…" |
| 5.5 | Someone with DB-owner rights disables the trigger and edits a row | Each entry stores `sha256(previous hash + its own fields)`. `verifyChain()` recomputes the chain and reports the first broken entry. The audit page shows a red "Tamper detected" banner | `g5` "an edit made behind the app's back … is detected" |
| 5.6 | Same, but delete a row | `seq` must be gap-free; a missing number is reported | `g5` "a removed entry is detected as a gap" |
| 5.7 | Concurrent writes fork the chain | `pg_advisory_xact_lock` serialises appends | `g5` "concurrent actions never fork the chain" |
| 5.8 | Entries vanish when a document or user is deleted | `audit_log` has no foreign keys; it keeps id and name snapshots | `g5` "entries survive deleting the document" |

## Accounts and password reset

Password reset is the easiest way to take over an account, so it gets the same treatment as
the guarantees. Tests: `test/auth-reset.test.js`.

| # | Attack | Defence | Test |
|---|---|---|---|
| A.1 | Use "Forgot password" to find out which emails have accounts | Same redirect and page for every email; the email is sent **after** the reply (not awaited), so timing doesn't differ either | "the reply is identical for a real and an unknown email…" |
| A.2 | Poison the reset link (send `Host: evil.com` so the email points at the attacker) | Links are built from configured `APP_URL` / Render's `RENDER_EXTERNAL_URL`, never from request headers | "the emailed link uses the configured app URL…" |
| A.3 | Guess or brute-force a reset token | 256-bit random token; malformed tokens refused before any query; 5 tries / 15 min / IP on the reset routes | "made-up or malformed tokens are refused" |
| A.4 | Steal reset tokens from a DB dump or backup | Only `sha256(token)` is stored, like session tokens | "only a hash of the token is stored" |
| A.5 | Reuse an old link (from email history, browser history, a forwarded mail) | Single use, 30-minute expiry, and every outstanding link for the account dies when any one is used or the password changes | "…is single-use", "an expired link is refused" |
| A.6 | Attacker already has a session (stolen cookie) and the victim resets the password | A reset or password change deletes **every** session for the account; the attacker is out on their next request | "…signs out every old session…" |
| A.7 | Flood someone's inbox with reset emails | Max 3 emails per account per hour (row-locked so parallel requests can't race past it); extra requests are logged as `denied` | "at most 3 reset emails per account per hour" |
| A.8 | CSRF: make a victim's browser submit the reset or change-password form | Origin check on every POST (`null` refused); logged-in forms also need the session CSRF token | "a cross-site POST to /forgot or /reset is refused", change-password test |
| A.9 | Change the password on an unattended logged-in computer | Changing it requires the **current** password; failures are audited | "change password needs the current one…" |
| A.10 | Reset page cached or the link leaked via Referer | `Cache-Control: no-store`; `Referrer-Policy: same-origin` and the page loads nothing from other origins | reset test checks `no-store` |

Every request, reset and change is in the audit trail (`password.reset.request`, `password.reset`,
`password.change`). Requests for unknown emails are recorded without an `actor_id`, so only
admins see them.

## What this does NOT protect against (honest limits)

- **A view-only user can still screenshot or capture what their own screen shows.** No web app
  can stop that. "View" means: no download endpoint, no Save prompt, and every view logged.
- **Someone who owns the database could rewrite the entire chain** (recompute every hash after
  an edit). The hash chain proves *internal* consistency. To be tamper-proof against the DB
  owner, the head hash (`GET /audit/verify` → `head`) has to be anchored somewhere they
  can't write to, e.g. posted daily to a separate system. That isn't done here.
- **User enumeration via sharing.** "No account uses that email" tells an owner whether an
  email is registered. I accepted this for usability: only logged-in users can see it, and
  login itself does not leak.
- **Rate limiting is per IP and in memory**, so it resets on restart and isn't shared across
  instances. That's fine for a single small instance.
- **Whoever controls your mailbox controls your account.** That's inherent to email reset.
  Reset emails go through Brevo (a third-party sender), which sees the link while delivering it;
  that's why links expire in 30 minutes and work once.
- **No breached-password check and no 2FA.** Minimum 10 characters; a check against known
  leaked passwords and TOTP would be the next steps.
- Files are stored in Postgres (`bytea`), not encrypted at the application layer. The hosting
  provider's at-rest encryption applies.
