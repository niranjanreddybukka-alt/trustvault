import express from 'express';
import rateLimit from 'express-rate-limit';
import { pool, tx } from '../db.js';
import { config } from '../config.js';
import { hashPassword, verifyPassword, burnPasswordCheck } from '../lib/passwords.js';
import { createSession, destroySession, setSessionCookie, clearSessionCookie } from '../lib/sessions.js';
import { appendAudit } from '../lib/audit.js';
import { createResetToken, findValidReset, consumeResets, resetEmail } from '../lib/resets.js';
import { sendMail } from '../lib/mailer.js';
import { html } from '../lib/html.js';
import { page, authPage, csrfField, passwordField } from '../views/layout.js';

export const authRouter = express.Router();
export const accountRouter = express.Router();

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const normEmail = (e) => String(e || '').trim().toLowerCase();
const PW_MIN = 10;
const PW_HINT = `At least ${PW_MIN} characters. A short sentence is easy to remember and hard to guess.`;

function pwProblem(password, confirm) {
  if (password.length < PW_MIN || password.length > 200) return `Password must be ${PW_MIN}–200 characters.`;
  if (confirm !== undefined && password !== confirm) return 'The two passwords don’t match.';
  return null;
}

// Slow down password guessing and signup spam. Skipped in tests.
const limiter = (limit) => rateLimit({
  windowMs: 15 * 60 * 1000,
  limit,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  skip: () => process.env.NODE_ENV === 'test',
});
const authLimiter = limiter(20);
const resetLimiter = limiter(5);

// A logged-in user can still reach these forms (e.g. opening a reset link); their POST then
// needs the session's CSRF token like every other authenticated POST.
const maybeCsrf = (req) => (req.csrfToken ? csrfField(req.csrfToken) : '');

// ---------- sign up / log in ----------

function loginForm(req, { error, email = '', ok } = {}) {
  return authPage({
    title: 'Log in',
    heading: 'Welcome back',
    sub: 'Log in to see your documents and what’s been shared with you.',
    flash: error ? { type: 'error', text: error } : ok ? { type: 'ok', text: ok } : null,
    body: html`<form method="post" action="/login" class="stack">
        ${maybeCsrf(req)}
        <div class="field"><label for="f-email">Email</label>
          <input type="email" id="f-email" name="email" value="${email}" required maxlength="254" autocomplete="username" ${email ? '' : html`autofocus`}></div>
        ${passwordField({ autocomplete: 'current-password' })}
        <p class="forgot"><a href="/forgot">Forgot password?</a></p>
        <button type="submit" class="block">Log in</button>
      </form>
      <p class="switch">New to TrustVault? <a href="/signup">Create an account</a></p>`,
  });
}

function signupForm(req, { error, email = '' } = {}) {
  return authPage({
    title: 'Sign up',
    heading: 'Create your account',
    sub: 'Free, and your documents stay private until you share them.',
    flash: error ? { type: 'error', text: error } : null,
    body: html`<form method="post" action="/signup" class="stack">
        ${maybeCsrf(req)}
        <div class="field"><label for="f-email">Email</label>
          <input type="email" id="f-email" name="email" value="${email}" required maxlength="254" autocomplete="username" ${email ? '' : html`autofocus`}></div>
        ${passwordField({ autocomplete: 'new-password', minlength: PW_MIN, hint: PW_HINT })}
        <button type="submit" class="block">Create account</button>
      </form>
      <p class="switch">Already have an account? <a href="/login">Log in</a></p>`,
  });
}

authRouter.get('/signup', (req, res) => (req.user ? res.redirect('/documents') : res.send(signupForm(req))));
authRouter.get('/login', (req, res) => (req.user ? res.redirect('/documents') : res.send(loginForm(req))));

authRouter.post('/signup', authLimiter, async (req, res, next) => {
  try {
    const email = normEmail(req.body.email);
    const password = String(req.body.password || '');
    if (!EMAIL_RE.test(email) || email.length > 254) {
      return res.status(400).send(signupForm(req, { email, error: 'Enter a valid email address.' }));
    }
    const problem = pwProblem(password);
    if (problem) return res.status(400).send(signupForm(req, { email, error: problem }));
    const hash = await hashPassword(password);
    const token = await tx(async (c) => {
      const ins = await c.query(
        'INSERT INTO users (email, password_hash) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING RETURNING id, email',
        [email, hash],
      );
      if (!ins.rows[0]) return null;
      const user = ins.rows[0];
      await appendAudit(c, { actor: user, action: 'signup' });
      await appendAudit(c, { actor: user, action: 'login', detail: 'after signup' });
      return createSession(c, user.id);
    });
    if (!token) {
      return res.status(409).send(signupForm(req, { email, error: 'That email is already registered. Log in instead, or use “Forgot password?”.' }));
    }
    setSessionCookie(res, token);
    res.redirect('/documents?ok=welcome');
  } catch (err) {
    next(err);
  }
});

authRouter.post('/login', authLimiter, async (req, res, next) => {
  try {
    const email = normEmail(req.body.email);
    const password = String(req.body.password || '');
    const { rows } = await pool.query('SELECT id, email, password_hash FROM users WHERE email = $1', [email]);
    const user = rows[0];
    const ok = user ? await verifyPassword(password, user.password_hash) : await burnPasswordCheck(password);

    if (!ok) {
      await tx((c) => appendAudit(c, {
        actor: user ? { id: user.id, email: user.email } : null,
        actorEmail: email.slice(0, 254),
        action: 'login',
        outcome: 'failure',
        detail: 'bad credentials',
      }));
      // Same message whether the email exists or not.
      return res.status(401).send(loginForm(req, { email, error: 'Wrong email or password.' }));
    }

    // Fresh token on every login: an old/planted cookie can never become authenticated.
    const token = await tx(async (c) => {
      await appendAudit(c, { actor: user, action: 'login' });
      return createSession(c, user.id);
    });
    setSessionCookie(res, token);
    res.redirect('/documents');
  } catch (err) {
    next(err);
  }
});

authRouter.post('/logout', async (req, res, next) => {
  try {
    if (req.user) {
      await tx(async (c) => {
        await appendAudit(c, { actor: req.user, action: 'logout' });
      });
    }
    await destroySession(req.sessionToken);
    clearSessionCookie(res);
    res.redirect('/login');
  } catch (err) {
    next(err);
  }
});

// ---------- forgot / reset password ----------

function forgotForm(req, { error, email = '' } = {}) {
  return authPage({
    title: 'Forgot password',
    heading: 'Forgot your password?',
    sub: 'Enter your account email and we’ll send you a link to choose a new one.',
    flash: error ? { type: 'error', text: error } : null,
    body: html`<form method="post" action="/forgot" class="stack">
        ${maybeCsrf(req)}
        <div class="field"><label for="f-email">Email</label>
          <input type="email" id="f-email" name="email" value="${email}" required maxlength="254" autocomplete="username" autofocus></div>
        <button type="submit" class="block">Send reset link</button>
      </form>
      <p class="switch"><a href="/login">← Back to log in</a></p>`,
  });
}

authRouter.get('/forgot', (req, res) => res.send(forgotForm(req)));

authRouter.post('/forgot', resetLimiter, async (req, res, next) => {
  try {
    const email = normEmail(req.body.email);
    if (!EMAIL_RE.test(email) || email.length > 254) {
      return res.status(400).send(forgotForm(req, { email, error: 'Enter a valid email address.' }));
    }
    const token = await tx(async (c) => {
      const { rows } = await c.query('SELECT id, email FROM users WHERE email = $1', [email]);
      const user = rows[0];
      if (!user) {
        // Visible to admins only (no actor_id, so it's in nobody's own log).
        await appendAudit(c, { actor: null, actorEmail: email, action: 'password.reset.request', outcome: 'failure', detail: 'no such account' });
        return null;
      }
      const t = await createResetToken(c, user.id);
      await appendAudit(c, {
        actor: user,
        action: 'password.reset.request',
        outcome: t ? 'success' : 'denied',
        detail: t ? 'reset link emailed' : 'hourly limit reached; no email sent',
      });
      return t;
    });
    if (token) {
      // Not awaited: the reply must not take longer when the account exists (no email probing by timing).
      const { subject, text, html: body } = resetEmail(`${config.appUrl}/reset/${token}`);
      sendMail({ to: email, subject, text, html: body }).catch((err) => console.error('reset email failed:', err.message));
    }
    // Same page whether or not the account exists, so the form can't be used to find accounts.
    res.redirect(303, '/forgot/sent');
  } catch (err) {
    next(err);
  }
});

authRouter.get('/forgot/sent', (req, res) => {
  res.send(authPage({
    title: 'Check your email',
    heading: 'Check your email',
    sub: 'If an account exists for that address, a reset link is on its way.',
    body: html`<ul class="steps">
        <li>The link expires in <strong>${config.resetTtlMinutes} minutes</strong> and works once.</li>
        <li>Nothing after a minute or two? Check your spam folder.</li>
        <li>Asking again sends a fresh link (up to 3 an hour).</li>
      </ul>
      <p class="switch"><a href="/login">← Back to log in</a> · <a href="/forgot">Send another link</a></p>`,
  }));
});

function resetForm(req, { token, email, error }) {
  return authPage({
    title: 'Choose a new password',
    heading: 'Choose a new password',
    sub: html`For <strong>${email}</strong>. You’ll be signed out everywhere else.`,
    flash: error ? { type: 'error', text: error } : null,
    body: html`<form method="post" action="/reset/${token}" class="stack">
        ${maybeCsrf(req)}
        <input type="text" name="username" value="${email}" autocomplete="username" hidden>
        ${passwordField({ label: 'New password', autocomplete: 'new-password', minlength: PW_MIN, hint: PW_HINT })}
        ${passwordField({ name: 'confirm', label: 'Confirm new password', autocomplete: 'new-password', minlength: PW_MIN })}
        <button type="submit" class="block">Save new password</button>
      </form>`,
  });
}

const badLink = () => authPage({
  title: 'Link expired',
  heading: 'This link has expired',
  sub: 'Reset links work once and only for a short time.',
  body: html`<a class="button block" href="/forgot">Send me a new link</a>
    <p class="switch"><a href="/login">← Back to log in</a></p>`,
});

authRouter.get('/reset/:token', async (req, res, next) => {
  try {
    res.set('Cache-Control', 'no-store');
    const r = await findValidReset(pool, req.params.token);
    if (!r) return res.status(404).send(badLink());
    res.send(resetForm(req, { token: req.params.token, email: r.email }));
  } catch (err) {
    next(err);
  }
});

authRouter.post('/reset/:token', resetLimiter, async (req, res, next) => {
  try {
    res.set('Cache-Control', 'no-store');
    const password = String(req.body.password || '');
    const confirm = String(req.body.confirm || '');
    const problem = pwProblem(password, confirm);
    if (problem) {
      const r = await findValidReset(pool, req.params.token);
      if (!r) return res.status(404).send(badLink());
      return res.status(400).send(resetForm(req, { token: req.params.token, email: r.email, error: problem }));
    }
    const hash = await hashPassword(password);
    const session = await tx(async (c) => {
      const r = await findValidReset(c, req.params.token, { lock: true });
      if (!r) return null;
      const user = { id: r.id, email: r.email };
      await c.query('UPDATE users SET password_hash = $1 WHERE id = $2', [hash, user.id]);
      await consumeResets(c, user.id);
      // Whoever knew the old password (or holds an old cookie) is out immediately.
      const killed = await c.query('DELETE FROM sessions WHERE user_id = $1', [user.id]);
      await appendAudit(c, { actor: user, action: 'password.reset', detail: `via emailed link; ${killed.rowCount} other session(s) signed out` });
      await appendAudit(c, { actor: user, action: 'login', detail: 'after password reset' });
      return createSession(c, user.id);
    });
    if (!session) return res.status(404).send(badLink());
    setSessionCookie(res, session);
    res.redirect(303, '/documents?ok=reset');
  } catch (err) {
    next(err);
  }
});

// ---------- account (signed in) ----------

function accountPage(req, { error, ok } = {}) {
  return page({
    title: 'Account',
    active: 'account',
    user: req.user,
    csrfToken: req.csrfToken,
    flash: error ? { type: 'error', text: error } : ok ? { type: 'ok', text: ok } : null,
    body: html`<section class="card narrow-wide">
      <h1>Account</h1>
      <dl class="meta"><dt>Email</dt><dd>${req.user.email}</dd><dt>Role</dt><dd>${req.user.role}</dd></dl>
    </section>
    <section class="card narrow-wide">
      <h2>Change password</h2>
      <p class="hint">Changing it signs you out on every other device.</p>
      <form method="post" action="/account/password" class="stack">
        ${csrfField(req.csrfToken)}
        <input type="text" name="username" value="${req.user.email}" autocomplete="username" hidden>
        ${passwordField({ name: 'current', label: 'Current password', autocomplete: 'current-password', id: 'f-current' })}
        ${passwordField({ label: 'New password', autocomplete: 'new-password', minlength: PW_MIN, hint: PW_HINT })}
        ${passwordField({ name: 'confirm', label: 'Confirm new password', autocomplete: 'new-password', minlength: PW_MIN })}
        <button type="submit">Change password</button>
      </form>
    </section>`,
  });
}

accountRouter.get('/account', (req, res) => res.send(accountPage(req, { ok: req.query.ok === 'password' ? 'Password changed. Other devices were signed out.' : null })));

accountRouter.post('/account/password', authLimiter, async (req, res, next) => {
  try {
    const current = String(req.body.current || '');
    const password = String(req.body.password || '');
    const confirm = String(req.body.confirm || '');
    const { rows } = await pool.query('SELECT password_hash FROM users WHERE id = $1', [req.user.id]);
    if (!(await verifyPassword(current, rows[0].password_hash))) {
      await tx((c) => appendAudit(c, { actor: req.user, action: 'password.change', outcome: 'failure', detail: 'wrong current password' }));
      return res.status(400).send(accountPage(req, { error: 'Your current password is wrong.' }));
    }
    const problem = pwProblem(password, confirm);
    if (problem) return res.status(400).send(accountPage(req, { error: problem }));
    const hash = await hashPassword(password);
    const token = await tx(async (c) => {
      await c.query('UPDATE users SET password_hash = $1 WHERE id = $2', [hash, req.user.id]);
      await consumeResets(c, req.user.id);
      const killed = await c.query('DELETE FROM sessions WHERE user_id = $1', [req.user.id]);
      await appendAudit(c, { actor: req.user, action: 'password.change', detail: `${killed.rowCount - 1} other session(s) signed out` });
      return createSession(c, req.user.id);
    });
    setSessionCookie(res, token);
    res.redirect(303, '/account?ok=password');
  } catch (err) {
    next(err);
  }
});

