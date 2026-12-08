# PROMPTS.md — how AI was used, and where it was wrong

I built TrustVault with Claude (Claude Code), working in my own terminal and repository.
I gave it the brief (the three screenshots of the challenge page) and chose the stack (Node +
Postgres) and host (Render). Below are the places where the AI's output was **wrong** or
**incomplete**, how each one was caught, and what was changed. The commits show these fixes.

## 1. CSRF check could be skipped with a multipart body

- **What the AI wrote first:** CSRF middleware that skipped any `multipart/form-data` request,
  because the upload route can only read the token after multer parses the body.
- **Why that was wrong:** only the upload route parses multipart. A multipart POST to
  `/documents/:id/delete` (or share/revoke) would arrive with an empty `req.body`. It would skip
  the global check, and no other check would run, so CSRF protection was bypassed on every
  route.
- **How it was caught:** reviewing the middleware before writing tests.
- **Fix:** multipart is accepted only on `POST /documents`, which checks the token itself; any
  other route gets 415. Test: `g1` "a multipart body cannot be used to slip past the CSRF check".

## 2. Admin silently downgraded by a share

- **What the AI wrote first:** `resolveAccess()` checked `shares` before the admin role.
- **Why that was wrong:** an admin who had also been given `view` on a document would be
  treated as `view` and lose admin rights on it (G4 says "owner or admin").
- **Fix:** the role is checked before the share lookup.

## 3. Every real browser form was rejected (403 "Cross-origin request refused")

- **What happened:** all 41 tests passed, but signing up in a real browser failed.
- **Why:** helmet's default `Referrer-Policy: no-referrer` makes Chrome send `Origin: null` on
  same-origin form POSTs. My Origin check correctly refused `null`. The tests used supertest,
  which sends no `Origin` header, so they never exercised this. **Passing tests did not prove
  the app worked in a browser.**
- **Fix:** `Referrer-Policy: same-origin`, plus tests that a real same-origin `Origin` is
  accepted and `null` is refused.

## 4. "View" on a PDF downloaded the file (would have failed G3)

- **What the AI wrote first:** `/view` streamed the PDF inline with a strict CSP that included
  `sandbox`.
- **Why that was wrong:** under `sandbox` (and on browsers without a PDF viewer, such as many
  phones), the browser **saves** the file. A view-only user would have received a download.
  The first attempted fix, dropping `sandbox` for PDFs, still downloaded in the test browser.
- **Fix (redesign):** `/view` is now an HTML page. Text is rendered server-side into it,
  images go in `<img>`, and PDFs are drawn onto `<canvas>` with PDF.js (served from our own
  origin, `isEvalSupported: false`). The bytes come from `/raw`, which is permission-checked
  and audited, and which redirects direct visits (`Sec-Fetch-Mode: navigate`) back to the viewer.

## 5. Found by a two-user browser walkthrough (owner + grantee)

I asked for a full manual run in a real browser: a second account, sharing, attacks typed into
the address bar, a forged delete form, a revoke made from a separate session while the grantee
stayed logged in, a tamper demo on the dev database, and phone width. All guarantees held.
It still found four problems the automated tests didn't:

- **Owner couldn't tell which document was being probed.** Denied entries deliberately store
  no document name, so the prober can't learn it from their own log. But that meant the owner
  saw only an id fragment too. Fix: the audit query joins the current name back in **only for
  the document's owner** (or an admin). Test added in `g1`.
- **Delete happened on one click**, with no confirmation. Our pages run no JavaScript, so
  there's no `confirm()`. Fix: `GET /documents/:id/delete` is a confirmation page (owner/admin
  only; only the POST deletes). Test added in `g4`.
- **Stylesheet changes didn't show** because `app.css` was cached for an hour. Fix: a version
  query string that changes on every deploy.
- **The share form lost the typed email** after an error. Fix: it is kept.

## 6. Small things

- `node --test test/` failed on Node 26 ("Cannot find module …/test"); it needed an explicit
  glob `"test/*.test.js"`.
- To make sure the tests can actually fail, I deliberately broke `resolveAccess()` (it gave
  everyone `download`): 11 tests failed. Then I restored it.

## 7. Second round: reviewer feedback on the UI and missing account features

Feedback after using the live app: the login form was missing the basics, **no show/hide
password toggle and no "Forgot password?" link**, and the pages looked plain. I asked for a
proper redesign, a working email-based password reset, and everything checked again.

- **Design decision I had to make:** the app ran with CSP `script-src 'none'`, so a show/hide
  button was impossible. I allowed `script-src 'self'` (our own static files only) together
  with `script-src-attr 'none'`, so inline scripts and `onclick=` handlers are still blocked.
  Every page still works with JavaScript off; the toggle just stays hidden.
- **Email on Render:** the free tier blocks outbound SMTP, so mail goes through Brevo's HTTPS
  API instead of SMTP. Locally (no key) the email is printed to the server console.
- **The reset flow was written threat-first** (see THREATS.md "Accounts and password reset"):
  no account enumeration, Host-header-proof links, hashed single-use 30-minute tokens, every
  session killed on reset, 3 emails/hour/account. 11 new tests.
- **AI mistake caught in the browser:** the new stylesheet set `display: block` on all text
  inputs, which **overrode the `hidden` attribute**. The hidden username field (there so
  password managers save the right account) showed up as an empty box on the Account page.
  The tests passed; only looking at the page found it. Fix: `[hidden] { display: none !important }`.
- **Not a bug, but I checked:** after a server restart the test browser looked logged out.
  Before "fixing" anything I proved with curl that a session survives a restart; the browser
  pane had dropped its own cookie.

## Things the AI got right that I checked rather than trusted

- That revoke is immediate under concurrency: I asked for a race test (20 downloads in flight,
  then revoke, then 20 more). It led to taking `FOR SHARE` on the grant row so revoke waits
  for in-flight reads.
- That denied attempts don't leak document names to the person probing (they can read their
  own audit entries). The audit writer drops the name on `denied` rows.

<!-- Keep adding entries as you continue: what you asked, what came back wrong, what you did. -->
