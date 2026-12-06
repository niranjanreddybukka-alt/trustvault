import { tx } from '../db.js';
import { appendAudit } from './audit.js';

/** Promote an existing user to admin, with an audit entry. Returns true if a change was made. */
export async function promoteToAdmin(email, via) {
  return tx(async (c) => {
    const r = await c.query(
      "UPDATE users SET role = 'admin' WHERE email = $1 AND role <> 'admin' RETURNING id, email",
      [email.trim().toLowerCase()],
    );
    if (!r.rows[0]) return false;
    await appendAudit(c, { actor: null, actorEmail: `system (${via})`, action: 'role.grant', detail: `${r.rows[0].email} → admin` });
    return true;
  });
}
