// CSRF defence, two independent layers:
//  1. The session cookie is SameSite=Lax, so other sites can't send it on a cross-site POST.
//  2. Every state-changing request from a logged-in user must carry the per-session
//     token (hidden form field), compared in constant time.
// Plus an Origin check for all POSTs, which also covers login/signup.
import crypto from 'node:crypto';

export function csrfOk(req) {
  if (!req.user) return true; // unauthenticated POSTs (login/signup) are covered by the Origin check
  const sent = String(req.body?._csrf ?? req.get('x-csrf-token') ?? '');
  const a = Buffer.from(sent);
  const b = Buffer.from(req.csrfToken || '');
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
}

export function originOk(req) {
  const origin = req.get('origin');
  if (!origin) return true; // non-browser clients; they can't ride a victim's cookie anyway
  try {
    return new URL(origin).host === req.get('host');
  } catch {
    return false;
  }
}

/** Middleware for every non-GET request (multipart is checked in its route after parsing). */
export function csrfProtection(req, res, next) {
  if (req.method === 'GET' || req.method === 'HEAD') return next();
  if (!originOk(req)) return res.status(403).send('Cross-origin request refused.');
  // Only the upload route parses multipart (and checks the token itself after parsing).
  // Anywhere else a multipart body would arrive unparsed and skip the check, so refuse it.
  if (req.is('multipart/form-data')) {
    return req.method === 'POST' && req.path === '/documents' ? next() : res.status(415).send('Unsupported body type.');
  }
  if (!csrfOk(req)) return res.status(403).send('Invalid or missing CSRF token.');
  next();
}
