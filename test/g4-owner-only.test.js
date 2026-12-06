// G4 — Only a document's owner (or an admin) can share, revoke or delete it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { pool, resetDb, user, uploadAs, share, revoke, del } from './helpers.js';
import { promoteToAdmin } from '../src/lib/admin.js';

let alice, bob, mallory, admin, docId;

before(async () => {
  await resetDb();
  alice = await user('alice@example.com');
  bob = await user('bob@example.com');
  mallory = await user('mallory@example.com');
  admin = await user('admin@example.com');
  await promoteToAdmin('admin@example.com', 'test');
  docId = await uploadAs(alice, 'contract.txt', 'CONTRACT');
  await share(alice, docId, 'bob@example.com', 'download');
});
after(() => pool.end());

const shareRows = async () => (await pool.query('SELECT grantee_id, permission FROM shares WHERE document_id=$1 ORDER BY grantee_id', [docId])).rows;

test('a stranger naming someone else’s document id is refused on share, revoke and delete', async () => {
  const before = await shareRows();
  assert.equal((await share(mallory, docId, 'mallory@example.com', 'download')).status, 404);
  assert.equal((await revoke(mallory, docId, bob.id)).status, 404);
  assert.equal((await del(mallory, docId)).status, 404);
  assert.deepEqual(await shareRows(), before);
  assert.equal((await pool.query('SELECT 1 FROM documents WHERE id=$1', [docId])).rowCount, 1);
});

test('a stranger cannot grant themselves access by sharing to their own email', async () => {
  await share(mallory, docId, 'mallory@example.com', 'download');
  assert.equal((await mallory.get(`/documents/${docId}/download`)).status, 404);
});

test('upload ignores any owner_id the client tries to set', async () => {
  const res = await mallory.post('/documents').field('_csrf', mallory.csrf).field('owner_id', alice.id)
    .attach('file', Buffer.from('m'), { filename: 'm.txt', contentType: 'text/plain' });
  const id = res.headers.location.match(/\/documents\/([0-9a-f-]{36})/)[1];
  const owner = (await pool.query('SELECT owner_id FROM documents WHERE id=$1', [id])).rows[0].owner_id;
  assert.equal(owner, mallory.id);
});

test('the delete confirmation page is owner/admin only, and only the POST deletes', async () => {
  assert.equal((await bob.get(`/documents/${docId}/delete`)).status, 404);
  assert.equal((await mallory.get(`/documents/${docId}/delete`)).status, 404);
  const confirm = await alice.get(`/documents/${docId}/delete`);
  assert.equal(confirm.status, 200);
  assert.match(confirm.text, /Yes, delete it/);
  assert.equal((await pool.query('SELECT 1 FROM documents WHERE id=$1', [docId])).rowCount, 1);
});

test('the owner can revoke and re-share', async () => {
  assert.equal((await revoke(alice, docId, bob.id)).status, 303);
  assert.equal((await share(alice, docId, 'bob@example.com', 'view')).status, 303);
});

test('an admin can share, revoke and delete any document — and it is audited as admin', async () => {
  assert.equal((await admin.get(`/documents/${docId}/download`)).status, 200);
  assert.equal((await share(admin, docId, 'mallory@example.com', 'view')).status, 303);
  assert.equal((await revoke(admin, docId, mallory.id)).status, 303);
  assert.equal((await del(admin, docId)).status, 303);
  const e = (await pool.query("SELECT * FROM audit_log WHERE action='delete' ORDER BY seq DESC LIMIT 1")).rows[0];
  assert.equal(e.actor_email, 'admin@example.com');
  assert.match(e.detail, /as admin/);
});

test('signing up cannot make you an admin', async () => {
  const r = await pool.query("SELECT role FROM users WHERE email = 'mallory@example.com'");
  assert.equal(r.rows[0].role, 'user');
});
