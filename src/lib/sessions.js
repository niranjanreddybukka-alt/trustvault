// Server-side sessions. The cookie holds only a random 256-bit token; the server
// looks it up on EVERY request, so logout / expiry take effect immediately.
import crypto from 'node:crypto';
import { pool } from '../db.js';
import { config } from '../config.js';

export const COOKIE_NAME = config.secureCookies ? '__Host-tv_session' : 'tv_session';

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

export async function createSession(client, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const csrf = crypto.randomBytes(32).toString('base64url');
  await client.query(
    `INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at)
     VALUES ($1, $2, $3, now() + make_interval(hours => $4))`,
    [sha256(token), userId, csrf, config.sessionTtlHours],
  );
  return token;
}

export async function destroySession(token) {
  if (token) await pool.query('DELETE FROM sessions WHERE token_hash = $1', [sha256(token)]);
}

export function setSessionCookie(res, token) {
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    secure: config.secureCookies,
    sameSite: 'lax',
    path: '/',
    maxAge: config.sessionTtlHours * 3600 * 1000,
  });
}

export function clearSessionCookie(res) {
  res.clearCookie(COOKIE_NAME, { httpOnly: true, secure: config.secureCookies, sameSite: 'lax', path: '/' });
}

function readCookie(req, name) {
  const header = req.headers.cookie;
  if (!header) return null;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1 && part.slice(0, idx).trim() === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return null;
}

/** Middleware: attaches req.user and req.csrfToken when the cookie maps to a live session. */
export async function loadSession(req, _res, next) {
  try {
    req.sessionToken = readCookie(req, COOKIE_NAME);
    req.user = null;
    if (req.sessionToken) {
      const { rows } = await pool.query(
        `SELECT u.id, u.email, u.role, s.csrf_token
           FROM sessions s JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = $1 AND s.expires_at > now()`,
        [sha256(req.sessionToken)],
      );
      if (rows[0]) {
        const { csrf_token: csrfToken, ...user } = rows[0];
        req.user = user;
        req.csrfToken = csrfToken;
      }
    }
    next();
  } catch (err) {
    next(err);
  }
}
