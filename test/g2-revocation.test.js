// G2 — Revoke means revoked, immediately, on every path, for a session that is still logged in.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { pool, resetDb, user, uploadAs, share, revoke, binary, bodyText } from './helpers.js';

let alice, bob, docId;
const SECRET = 'Q3-FORECAST-77a1';

before(async () => {
  await resetDb();
  alice = await user('alice@example.com');
  bob = await user('bob@example.com');
  docId = await uploadAs(alice, 'forecast.txt', SECRET);
});
after(() => pool.end());

const paths = (id) => [`/documents/${id}`, `/documents/${id}/view`, `/documents/${id}/download`];

test('after revoke, the same logged-in session loses every path at once', async () => {
  assert.equal((await share(alice, docId, 'bob@example.com', 'download')).status, 303);
  for (const p of paths(docId)) assert.equal((await bob.get(p)).status, 200, `before revoke ${p}`);

  assert.equal((await revoke(alice, docId, bob.id)).status, 303);

  for (const p of paths(docId)) {
    const res = await binary(bob.get(p));
    assert.equal(res.status, 404, `after revoke ${p}`);
    assert.ok(!bodyText(res).includes(SECRET));
  }
  const list = await bob.get('/documents');
  assert.ok(!list.text.includes('forecast.txt'));
});

test('re-sharing restores access and revoking again removes it again', async () => {
  await share(alice, docId, 'bob@example.com', 'view');
  assert.equal((await bob.get(`/documents/${docId}/view`)).status, 200);
  await revoke(alice, docId, bob.id);
  assert.equal((await bob.get(`/documents/${docId}/view`)).status, 404);
});

test('a download URL copied before revoke is dead after it', async () => {
  await share(alice, docId, 'bob@example.com', 'download');
  const url = `/documents/${docId}/download`;
  const first = await binary(bob.get(url));
  assert.equal(bodyText(first), SECRET);
  await revoke(alice, docId, bob.id);
  assert.equal((await bob.get(url)).status, 404);
});

test('responses are never cacheable, so a browser cannot replay a revoked file from cache', async () => {
  await share(alice, docId, 'bob@example.com', 'download');
  const res = await bob.get(`/documents/${docId}/download`);
  assert.match(res.headers['cache-control'], /no-store/);
  await revoke(alice, docId, bob.id);
});

test('revoke racing with many in-flight downloads: once revoke returns, nothing else gets through', async () => {
  await share(alice, docId, 'bob@example.com', 'download');
  const inflight = Array.from({ length: 20 }, () => bob.get(`/documents/${docId}/download`));
  const r = await revoke(alice, docId, bob.id);
  assert.equal(r.status, 303);
  await Promise.all(inflight); // these may succeed or fail: they started before revoke

  const after = await Promise.all(Array.from({ length: 20 }, () => binary(bob.get(`/documents/${docId}/download`))));
  for (const res of after) {
    assert.equal(res.status, 404);
    assert.ok(!bodyText(res).includes(SECRET));
  }
});

test('PDF raw bytes (used by the in-page viewer) are refused right after revoke', async () => {
  const res = await alice.post('/documents').field('_csrf', alice.csrf)
    .attach('file', Buffer.from('%PDF-1.4 PDF-SECRET'), { filename: 'r.pdf', contentType: 'application/pdf' });
  const pid = res.headers.location.match(/\/documents\/([0-9a-f-]{36})/)[1];
  await share(alice, pid, 'bob@example.com', 'view');
  assert.equal((await bob.get(`/documents/${pid}/raw`)).status, 200);
  await revoke(alice, pid, bob.id);
  const after = await binary(bob.get(`/documents/${pid}/raw`));
  assert.equal(after.status, 404);
  assert.ok(!bodyText(after).includes('PDF-SECRET'));
});

test('deleting the document kills every grant too', async () => {
  await share(alice, docId, 'bob@example.com', 'download');
  await alice.post(`/documents/${docId}/delete`).type('form').send({ _csrf: alice.csrf });
  for (const p of paths(docId)) assert.equal((await bob.get(p)).status, 404);
});
