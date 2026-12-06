// Tamper-evident audit trail.
//
// Three layers:
//  1. The app has no code path that updates or deletes audit rows.
//  2. Postgres triggers reject UPDATE / DELETE / TRUNCATE on audit_log (migration 001).
//  3. Every entry stores the SHA-256 of the previous entry plus its own fields, so any
//     edit made outside the app (e.g. someone with raw DB access dropping the trigger)
//     breaks the chain and verifyChain() reports exactly where.
import crypto from 'node:crypto';

export const GENESIS_HASH = '0'.repeat(64);
const CHAIN_LOCK_KEY = 74_1001; // arbitrary constant: serialises appends so seq/prev_hash never fork

function canonical(e) {
  return JSON.stringify([
    String(e.seq),
    new Date(e.occurred_at).toISOString(),
    e.actor_id ?? null,
    e.actor_email ?? null,
    e.action,
    e.outcome,
    e.document_id ?? null,
    e.document_name ?? null,
    e.doc_owner_id ?? null,
    e.detail ?? null,
    e.prev_hash,
  ]);
}

export function entryHash(e) {
  return crypto.createHash('sha256').update(canonical(e)).digest('hex');
}

/**
 * Append one entry. MUST be called with the same client/transaction as the
 * action it describes, so the action and its log line commit together.
 */
export async function appendAudit(client, {
  actor = null,          // { id, email } or null
  actorEmail = null,     // for failed logins where there is no user
  action,                // e.g. 'login', 'upload', 'share', 'revoke', 'view', 'download', 'delete'
  outcome = 'success',   // 'success' | 'denied' | 'failure'
  document = null,       // { id, filename, owner_id } or null
  documentId = null,     // raw id when the document is unknown / not visible to the actor
  detail = null,
}) {
  await client.query('SELECT pg_advisory_xact_lock($1)', [CHAIN_LOCK_KEY]);
  const last = await client.query('SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1');
  const prev = last.rows[0];

  const entry = {
    seq: prev ? Number(prev.seq) + 1 : 1,
    occurred_at: new Date().toISOString(),
    actor_id: actor?.id ?? null,
    actor_email: actor?.email ?? actorEmail ?? null,
    action,
    outcome,
    document_id: document?.id ?? documentId ?? null,
    // Never record the name on a denied attempt: the actor can read their own
    // entries, and that would leak the name of a document they can't access.
    document_name: outcome === 'denied' ? null : document?.filename ?? null,
    doc_owner_id: document?.owner_id ?? null,
    detail,
    prev_hash: prev ? prev.hash : GENESIS_HASH,
  };
  entry.hash = entryHash(entry);

  await client.query(
    `INSERT INTO audit_log (seq, occurred_at, actor_id, actor_email, action, outcome,
       document_id, document_name, doc_owner_id, detail, prev_hash, hash)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
    [entry.seq, entry.occurred_at, entry.actor_id, entry.actor_email, entry.action, entry.outcome,
      entry.document_id, entry.document_name, entry.doc_owner_id, entry.detail, entry.prev_hash, entry.hash],
  );
  return entry;
}

/** Recompute the whole chain. Returns { ok, count, brokenAt?, reason? }. */
export async function verifyChain(db) {
  const { rows } = await db.query('SELECT * FROM audit_log ORDER BY seq ASC');
  let prevHash = GENESIS_HASH;
  let expectedSeq = 1;
  for (const row of rows) {
    if (Number(row.seq) !== expectedSeq) {
      return { ok: false, count: rows.length, brokenAt: expectedSeq, reason: `entry #${expectedSeq} is missing` };
    }
    if (row.prev_hash !== prevHash) {
      return { ok: false, count: rows.length, brokenAt: Number(row.seq), reason: 'previous-hash link does not match' };
    }
    if (entryHash(row) !== row.hash) {
      return { ok: false, count: rows.length, brokenAt: Number(row.seq), reason: 'entry contents were altered' };
    }
    prevHash = row.hash;
    expectedSeq += 1;
  }
  return { ok: true, count: rows.length, head: prevHash };
}
