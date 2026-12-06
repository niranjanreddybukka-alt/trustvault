// The single place that decides who may do what to a document.
// Every document route goes through resolveAccess(); nothing trusts the client.

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const isUuid = (s) => typeof s === 'string' && UUID_RE.test(s);

// What each access level may do.
const CAN = {
  owner: new Set(['view', 'download', 'manage']),
  admin: new Set(['view', 'download', 'manage']),
  download: new Set(['view', 'download']),
  view: new Set(['view']),
};

/**
 * Look up the document and the caller's live access level in one query.
 * `lockShare` takes a FOR SHARE lock on the grant row, so a concurrent revoke
 * waits until this request's transaction is finished — once revoke returns,
 * no request that passed the check can still be in flight.
 *
 * Returns { doc, level } where level is 'owner' | 'admin' | 'download' | 'view' | null.
 * doc is null if the id is malformed or doesn't exist.
 */
export async function resolveAccess(client, user, documentId, { withContent = false, lockShare = false } = {}) {
  if (!user || !isUuid(documentId)) return { doc: null, level: null };

  const cols = `d.id, d.owner_id, d.filename, d.mime_type, d.size_bytes, d.sha256, d.created_at${withContent ? ', d.content' : ''}`;
  const { rows } = await client.query(`SELECT ${cols} FROM documents d WHERE d.id = $1`, [documentId]);
  const doc = rows[0];
  if (!doc) return { doc: null, level: null };

  if (doc.owner_id === user.id) return { doc, level: 'owner' };
  if (user.role === 'admin') return { doc, level: 'admin' };

  const share = await client.query(
    `SELECT permission FROM shares WHERE document_id = $1 AND grantee_id = $2${lockShare ? ' FOR SHARE' : ''}`,
    [documentId, user.id],
  );
  if (share.rows[0]) return { doc, level: share.rows[0].permission };
  return { doc, level: null };
}

export function can(level, action) {
  return Boolean(level && CAN[level]?.has(action));
}
