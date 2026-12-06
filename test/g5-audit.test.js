// G5 — The audit trail is complete (exactly one entry per action) and tamper-evident.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { app, pool, resetDb, user, uploadAs, share, revoke, del, auditCount, lastAudit, PASSWORD } from './helpers.js';
import { verifyChain } from '../src/lib/audit.js';

let alice, bob, docId;

before(async () => {
  await resetDb();
  alice = await user('alice@example.com');
  bob = await user('bob@example.com');
});
after(() => pool.end());

async function expectOneEntry(fn, { action, outcome = 'success', actor }) {
  const before = await auditCount();
  const out = await fn();
  assert.equal(await auditCount(), before + 1, `${action}: expected exactly one new entry`);
  const [e] = await lastAudit();
  assert.equal(e.action, action);
  assert.equal(e.outcome, outcome);
  if (actor) assert.equal(e.actor_email, actor);
  assert.ok(e.occurred_at instanceof Date);
  return { out, e };
}

test('upload, share, view, download, revoke, delete each write exactly one entry with who/what/which/when', async () => {
  const { out: id, e: up } = await expectOneEntry(() => uploadAs(alice, 'ledger.txt', 'LEDGER'), { action: 'upload', actor: 'alice@example.com' });
  docId = id;
  assert.equal(up.document_id, docId);
  assert.equal(up.document_name, 'ledger.txt');

  await expectOneEntry(() => share(alice, docId, 'bob@example.com', 'download'), { action: 'share', actor: 'alice@example.com' });
  await expectOneEntry(() => bob.get(`/documents/${docId}/view`), { action: 'view', actor: 'bob@example.com' });
  await expectOneEntry(() => bob.get(`/documents/${docId}/download`), { action: 'download', actor: 'bob@example.com' });
  await expectOneEntry(() => revoke(alice, docId, bob.id), { action: 'revoke', actor: 'alice@example.com' });
  await expectOneEntry(() => bob.get(`/documents/${docId}/download`), { action: 'download', outcome: 'denied', actor: 'bob@example.com' });
});

test('login success and failure each write exactly one entry', async () => {
  await expectOneEntry(
    () => request(app).post('/login').type('form').send({ email: 'alice@example.com', password: PASSWORD }),
    { action: 'login', actor: 'alice@example.com' },
  );
  await expectOneEntry(
    () => request(app).post('/login').type('form').send({ email: 'alice@example.com', password: 'wrong-password!!' }),
    { action: 'login', outcome: 'failure', actor: 'alice@example.com' },
  );
  await expectOneEntry(
    () => request(app).post('/login').type('form').send({ email: 'nobody@example.com', password: 'whatever-123' }),
    { action: 'login', outcome: 'failure', actor: 'nobody@example.com' },
  );
});

test('entries survive deleting the document', async () => {
  await expectOneEntry(() => del(alice, docId), { action: 'delete', actor: 'alice@example.com' });
  const rows = await pool.query('SELECT action FROM audit_log WHERE document_id = $1 ORDER BY seq', [docId]);
  assert.deepEqual(rows.rows.map((r) => r.action), ['upload', 'share', 'view', 'download', 'revoke', 'download', 'delete']);
});

test('the chain verifies when nothing has been touched', async () => {
  const v = await verifyChain(pool);
  assert.equal(v.ok, true);
  assert.ok(v.count > 5);
});

test('the database itself refuses UPDATE, DELETE and TRUNCATE on audit_log', async () => {
  await assert.rejects(pool.query("UPDATE audit_log SET actor_email = 'someone-else' WHERE seq = 1"), /append-only/);
  await assert.rejects(pool.query('DELETE FROM audit_log WHERE seq = 1'), /append-only/);
  await assert.rejects(pool.query('TRUNCATE audit_log'), /append-only/);
});

test('the app exposes no way to change the trail', async () => {
  for (const method of ['post', 'put', 'patch', 'delete']) {
    const res = await alice[method]('/audit').type('form').send({ _csrf: alice.csrf });
    assert.equal(res.status, 404, method);
  }
  assert.equal((await verifyChain(pool)).ok, true);
});

test('owners see their documents’ trail; others cannot read it', async () => {
  const id = await uploadAs(alice, 'private-trail.txt', 'X');
  const own = await alice.get(`/documents/${id}/audit`);
  assert.equal(own.status, 200);
  assert.ok(own.text.includes('upload'));
  assert.equal((await bob.get(`/documents/${id}/audit`)).status, 404);
  const bobsView = await bob.get('/audit');
  assert.ok(!bobsView.text.includes('private-trail.txt'));
});

test('an edit made behind the app’s back (trigger disabled, raw SQL) is detected', async () => {
  await pool.query('ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update');
  await pool.query("UPDATE audit_log SET actor_email = 'innocent@example.com' WHERE seq = 3");
  await pool.query('ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update');
  const v = await verifyChain(pool);
  assert.equal(v.ok, false);
  assert.equal(v.brokenAt, 3);
  const page = await alice.get('/audit');
  assert.match(page.text, /Tamper detected at entry #3/);
});

test('a removed entry is detected as a gap', async () => {
  await resetDb();
  const a = await user('a@example.com');
  await uploadAs(a, 'one.txt', '1');
  await uploadAs(a, 'two.txt', '2');
  await pool.query('ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update');
  await pool.query('DELETE FROM audit_log WHERE seq = 2');
  await pool.query('ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update');
  const v = await verifyChain(pool);
  assert.equal(v.ok, false);
  assert.equal(v.brokenAt, 2);
});

test('concurrent actions never fork the chain', async () => {
  await resetDb();
  const a = await user('a@example.com');
  await Promise.all(Array.from({ length: 15 }, (_, i) => uploadAs(a, `f${i}.txt`, String(i))));
  const v = await verifyChain(pool);
  assert.equal(v.ok, true);
  assert.equal(v.count, 2 + 15); // signup + login + 15 uploads
});
