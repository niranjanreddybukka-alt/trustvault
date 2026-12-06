import express from 'express';
import rateLimit from 'express-rate-limit';
import { pool, tx } from '../db.js';
import { hashPassword, verifyPassword, burnPasswordCheck } from '../lib/passwords.js';
import { createSession, destroySession, setSessionCookie, clearSessionCookie } from '../lib/sessions.js';
import { appendAudit } from '../lib/audit.js';
import { html } from '../lib/html.js';
import { page } from '../views/layout.js';

export const authRouter = express.Router();

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const normEmail = (e) => String(e || '').trim().toLowerCase();

// Slow down password guessing and signup spam. Skipped in tests.
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  skip: () => process.env.NODE_ENV === 'test',
});

function form({ mode, error, email = '' }) {
  const isSignup = mode === 'signup';
  return page({
    title: isSignup ? 'Sign up' : 'Log in',
    flash: error ? { type: 'error', text: error } : null,
    body: html`<section class="card narrow">
      <h1>${isSignup ? 'Create an account' : 'Log in'}</h1>
      <form method="post" action="/${mode}">
        <label>Email <input type="email" name="email" value="${email}" required maxlength="254" autocomplete="username"></label>
        <label>Password <input type="password" name="password" required minlength="${isSignup ? 10 : 1}" maxlength="200"
          autocomplete="${isSignup ? 'new-password' : 'current-password'}"></label>
        ${isSignup ? html`<p class="hint">At least 10 characters.</p>` : ''}
        <button type="submit">${isSignup ? 'Sign up' : 'Log in'}</button>
      </form>
      <p class="hint">${isSignup
        ? html`Already have an account? <a href="/login">Log in</a>`
        : html`New here? <a href="/signup">Create an account</a>`}</p>
    </section>`,
  });
}

authRouter.get('/signup', (req, res) => (req.user ? res.redirect('/documents') : res.send(form({ mode: 'signup' }))));
authRouter.get('/login', (req, res) => (req.user ? res.redirect('/documents') : res.send(form({ mode: 'login' }))));

authRouter.post('/signup', authLimiter, async (req, res, next) => {
  try {
    const email = normEmail(req.body.email);
    const password = String(req.body.password || '');
    if (!EMAIL_RE.test(email) || email.length > 254) {
      return res.status(400).send(form({ mode: 'signup', email, error: 'Enter a valid email address.' }));
    }
    if (password.length < 10 || password.length > 200) {
      return res.status(400).send(form({ mode: 'signup', email, error: 'Password must be 10–200 characters.' }));
    }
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
      return res.status(409).send(form({ mode: 'signup', email, error: 'That email is already registered. Log in instead.' }));
    }
    setSessionCookie(res, token);
    res.redirect('/documents');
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
      return res.status(401).send(form({ mode: 'login', email, error: 'Wrong email or password.' }));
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
