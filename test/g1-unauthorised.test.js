// G1 — No unauthorised access, ever. Authorisation is checked on the server for every access.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import request from 'supertest';
import { app, pool, resetDb, user, uploadAs, share, binary, bodyText, lastAudit } from './helpers.js';

let alice, mallory, docId;
const SECRET = 'ALICE-PAYROLL-9f81';

before(async () => {
  await resetDb();
  alice = await user('alice@example.com');
  mallory = await user('mallory@example.com');
  docId = await uploadAs(alice, 'payroll.txt', SECRET);
});
after(() => pool.end());

const paths = (id) => [`/documents/${id}`, `/documents/${id}/view`, `/documents/${id}/raw`, `/documents/${id}/download`, `/documents/${id}/audit`];

test('a new upload is private: a logged-in stranger cannot reach it by id on any route', async () => {
  for (const p of paths(docId)) {
    const res = await binary(mallory.get(p));
    assert.equal(res.status, 404, p);
    assert.ok(!bodyText(res).includes(SECRET), `${p} leaked content`);
    assert.ok(!bodyText(res).includes('payroll.txt'), `${p} leaked filename`);
  }
});

test('the stranger does not see it listed anywhere', async () => {
  const list = await mallory.get('/documents');
  assert.ok(!list.text.includes('payroll.txt'));
  assert.ok(!list.text.includes(docId));
  const audit = await mallory.get('/audit');
  assert.ok(!audit.text.includes('payroll.txt'));
});

test('anonymous requests (no cookie) are bounced to login without content', async () => {
  for (const p of paths(docId)) {
    const res = await binary(request(app).get(p));
    assert.equal(res.status, 302, p);
    assert.equal(res.headers.location, '/login');
    assert.ok(!bodyText(res).includes(SECRET));
  }
});

test('a forged or stale session cookie is treated as anonymous', async () => {
  const forged = crypto.randomBytes(32).toString('base64url');
  const res = await request(app).get(`/documents/${docId}/download`).set('Cookie', `tv_session=${forged}`);
  assert.equal(res.status, 302);
});

test('guessed, malformed and injection-style ids are all refused the same way', async () => {
  const ids = [crypto.randomUUID(), 'abc', '1', "' OR '1'='1", `${docId}'--`, '..%2F..%2Fetc%2Fpasswd', docId.toUpperCase().replace(/./, 'f')];
  for (const id of ids) {
    for (const p of paths(encodeURIComponent(id))) {
      const res = await binary(mallory.get(p));
      assert.ok([404].includes(res.status), `${p} -> ${res.status}`);
      assert.ok(!bodyText(res).includes(SECRET));
    }
  }
});

test('a refused attempt is recorded as denied, without leaking the document name to the prober', async () => {
  await mallory.get(`/documents/${docId}/download`);
  const [e] = await lastAudit();
  assert.equal(e.action, 'download');
  assert.equal(e.outcome, 'denied');
  assert.equal(e.actor_email, 'mallory@example.com');
  assert.equal(e.document_id, docId);
  assert.equal(e.document_name, null);
  assert.equal(e.doc_owner_id, alice.id); // so Alice can see someone tried

  // The prober's own audit page shows the attempt by id only; the owner's shows the name.
  const probersView = await mallory.get('/audit');
  assert.ok(!probersView.text.includes('payroll.txt'));
  const ownersView = await alice.get('/audit');
  assert.match(ownersView.text, /mallory@example\.com[\s\S]*?download[\s\S]*?denied[\s\S]*?payroll\.txt/);
});

test('state-changing requests without the CSRF token are refused', async () => {
  const res = await alice.post(`/documents/${docId}/shares`).type('form').send({ email: 'mallory@example.com', permission: 'download' });
  assert.equal(res.status, 403);
  const n = await pool.query('SELECT count(*)::int AS n FROM shares');
  assert.equal(n.rows[0].n, 0);
});

test('a cross-site POST (foreign Origin) is refused even with a token', async () => {
  const res = await alice.post(`/documents/${docId}/shares`).set('Origin', 'https://evil.example')
    .type('form').send({ _csrf: alice.csrf, email: 'mallory@example.com', permission: 'download' });
  assert.equal(res.status, 403);
});

test('a same-origin browser POST (real Origin header) is accepted; an opaque "null" origin is not', async () => {
  const ok = await request(app).post('/login').set('Host', 'tv.local').set('Origin', 'http://tv.local')
    .type('form').send({ email: 'alice@example.com', password: 'correct horse battery' });
  assert.equal(ok.status, 302);
  const nul = await request(app).post('/login').set('Origin', 'null')
    .type('form').send({ email: 'alice@example.com', password: 'correct horse battery' });
  assert.equal(nul.status, 403);
});

test('pages send a Referrer-Policy that keeps the Origin header on our own forms', async () => {
  const res = await request(app).get('/login');
  assert.equal(res.headers['referrer-policy'], 'same-origin');
});

test('a multipart body cannot be used to slip past the CSRF check on non-upload routes', async () => {
  const res = await alice.post(`/documents/${docId}/delete`).field('x', '1');
  assert.equal(res.status, 415);
  const still = await pool.query('SELECT 1 FROM documents WHERE id = $1', [docId]);
  assert.equal(still.rowCount, 1);
});

test('access to one document does not leak to another document of the same owner', async () => {
  const other = await uploadAs(alice, 'other.txt', 'OTHER-SECRET');
  assert.equal((await share(alice, docId, 'mallory@example.com', 'download')).status, 303);
  const res = await binary(mallory.get(`/documents/${other}/download`));
  assert.equal(res.status, 404);
  assert.ok(!bodyText(res).includes('OTHER-SECRET'));
});

test('session cookie is HttpOnly and SameSite', async () => {
  const res = await request(app).post('/signup').type('form').send({ email: 'cookie@example.com', password: 'correct horse battery' });
  const cookie = res.headers['set-cookie'][0];
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /SameSite=Lax/i);
});
