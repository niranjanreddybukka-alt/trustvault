// Password-reset tokens: random 256-bit, stored hashed, single use, short-lived.
import crypto from 'node:crypto';
import { config } from '../config.js';

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

// At most this many reset emails per account per hour, so the form can't be used to
// flood someone's inbox. Further requests still get the same "check your email" page.
export const RESETS_PER_HOUR = 3;

/** Returns a new raw token, or null if this account hit the hourly cap. */
export async function createResetToken(client, userId) {
  // Serialise per user so two parallel requests can't both slip under the cap.
  await client.query('SELECT 1 FROM users WHERE id = $1 FOR UPDATE', [userId]);
  const { rows } = await client.query(
    "SELECT count(*)::int AS n FROM password_resets WHERE user_id = $1 AND created_at > now() - interval '1 hour'",
    [userId],
  );
  if (rows[0].n >= RESETS_PER_HOUR) return null;
  const token = crypto.randomBytes(32).toString('base64url');
  await client.query(
    `INSERT INTO password_resets (token_hash, user_id, expires_at)
     VALUES ($1, $2, now() + make_interval(mins => $3))`,
    [sha256(token), userId, config.resetTtlMinutes],
  );
  return token;
}

/** The user a live (unused, unexpired) token belongs to, or null. `lock` holds the row for the transaction. */
export async function findValidReset(client, token, { lock = false } = {}) {
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const { rows } = await client.query(
    `SELECT r.token_hash, u.id, u.email
       FROM password_resets r JOIN users u ON u.id = r.user_id
      WHERE r.token_hash = $1 AND r.used_at IS NULL AND r.expires_at > now()
      ${lock ? 'FOR UPDATE OF r' : ''}`,
    [sha256(token)],
  );
  return rows[0] || null;
}

/** Burns this token and every other outstanding token for the user. */
export async function consumeResets(client, userId) {
  await client.query('UPDATE password_resets SET used_at = now() WHERE user_id = $1 AND used_at IS NULL', [userId]);
}

export function resetEmail(link) {
  const mins = config.resetTtlMinutes;
  return {
    subject: 'Reset your TrustVault password',
    text: `Someone (hopefully you) asked to reset the password for this TrustVault account.

Choose a new password here (the link works once and expires in ${mins} minutes):
${link}

If you didn't ask for this, ignore this email. Your password stays the same.`,
    html: `<div style="font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:480px;margin:auto;color:#1c2330">
  <h2 style="margin:0 0 12px">Reset your TrustVault password</h2>
  <p>Someone (hopefully you) asked to reset the password for this TrustVault account.</p>
  <p style="margin:24px 0"><a href="${link}" style="background:#4f46e5;color:#fff;padding:12px 20px;border-radius:8px;text-decoration:none;font-weight:600">Choose a new password</a></p>
  <p style="color:#5d6676;font-size:14px">The link works once and expires in ${mins} minutes. If you didn't ask for this, ignore this email. Your password stays the same.</p>
</div>`,
  };
}
