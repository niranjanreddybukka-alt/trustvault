// G3 — Permission levels are enforced on the server: view cannot download; only an owner changes sharing.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { pool, resetDb, user, uploadAs, share, revoke, del, binary, bodyText } from './helpers.js';

let alice, viewer, downloader, carol, docId;
const SECRET = 'BOARD-MINUTES-c41e';

before(async () => {
  await resetDb();
  alice = await user('alice@example.com');
  viewer = await user('viewer@example.com');
  downloader = await user('downloader@example.com');
  carol = await user('carol@example.com');
  docId = await uploadAs(alice, 'minutes.txt', SECRET);
  await share(alice, docId, 'viewer@example.com', 'view');
  await share(alice, docId, 'downloader@example.com', 'download');
});
after(() => pool.end());

test('view-only user can view (rendered in our page) but the download endpoint refuses them', async () => {
  const v = await viewer.get(`/documents/${docId}/view`);
  assert.equal(v.status, 200);
  assert.match(v.headers['content-type'], /^text\/html/);
  assert.ok(v.text.includes(SECRET));
  assert.equal(v.headers['content-disposition'], undefined);
  const d = await binary(viewer.get(`/documents/${docId}/download`));
  assert.equal(d.status, 404);
  assert.ok(!bodyText(d).includes(SECRET));
});

test('PDF view: viewer page + raw bytes for the in-page renderer; a direct visit to raw is bounced, never saved', async () => {
  const pdf = '%PDF-1.4 fake minimal pdf CONFIDENTIAL-PDF';
  const res = await alice.post('/documents').field('_csrf', alice.csrf)
    .attach('file', Buffer.from(pdf), { filename: 'deck.pdf', contentType: 'application/pdf' });
  const pid = res.headers.location.match(/\/documents\/([0-9a-f-]{36})/)[1];
  await share(alice, pid, 'viewer@example.com', 'view');

  const page = await viewer.get(`/documents/${pid}/view`);
  assert.equal(page.status, 200);
  assert.ok(page.text.includes(`data-src="/documents/${pid}/raw"`));
  assert.ok(!page.text.includes(`/documents/${pid}/download`));

  const nav = await viewer.get(`/documents/${pid}/raw`).set('Sec-Fetch-Mode', 'navigate');
  assert.equal(nav.status, 303);
  assert.equal(nav.headers.location, `/documents/${pid}/view`);

  const raw = await binary(viewer.get(`/documents/${pid}/raw`).set('Sec-Fetch-Mode', 'cors'));
  assert.equal(raw.status, 200);
  assert.equal(raw.headers['content-type'], 'application/pdf');
  assert.match(raw.headers['content-disposition'], /^inline/);
  assert.match(raw.headers['content-security-policy'], /sandbox/);

  assert.equal((await viewer.get(`/documents/${pid}/download`)).status, 404);
  assert.equal((await carol.get(`/documents/${pid}/raw`)).status, 404);
});

test('raw endpoint only serves image/PDF types (text is rendered server-side instead)', async () => {
  assert.equal((await viewer.get(`/documents/${docId}/raw`)).status, 415);
});

test('the view-only page does not offer a download button (and the server refuses it anyway)', async () => {
  const pageRes = await viewer.get(`/documents/${docId}`);
  assert.ok(!pageRes.text.includes(`/documents/${docId}/download`));
});

test('download user gets an attachment with a generic content type', async () => {
  const d = await binary(downloader.get(`/documents/${docId}/download`));
  assert.equal(d.status, 200);
  assert.match(d.headers['content-disposition'], /^attachment/);
  assert.equal(d.headers['content-type'], 'application/octet-stream');
  assert.equal(bodyText(d), SECRET);
});

test('downgrading download → view takes effect on the next request', async () => {
  await share(alice, docId, 'downloader@example.com', 'view');
  assert.equal((await downloader.get(`/documents/${docId}/download`)).status, 404);
  assert.equal((await downloader.get(`/documents/${docId}/view`)).status, 200);
  await share(alice, docId, 'downloader@example.com', 'download');
});

test('grantees (view or download) cannot share, revoke or delete', async () => {
  for (const g of [viewer, downloader]) {
    assert.equal((await share(g, docId, 'carol@example.com', 'download')).status, 404);
    assert.equal((await revoke(g, docId, viewer.id)).status, 404);
    assert.equal((await del(g, docId)).status, 404);
  }
  assert.equal((await carol.get(`/documents/${docId}/view`)).status, 404);
  const shares = await pool.query('SELECT grantee_id FROM shares WHERE document_id = $1', [docId]);
  assert.equal(shares.rowCount, 2);
  assert.equal((await pool.query('SELECT 1 FROM documents WHERE id=$1', [docId])).rowCount, 1);
});

test('an invalid permission value is rejected, not stored', async () => {
  const res = await share(alice, docId, 'carol@example.com', 'admin');
  assert.equal(res.status, 400);
  assert.equal((await carol.get(`/documents/${docId}/view`)).status, 404);
});

test('HTML/SVG uploads are never rendered inline (stored-XSS guard)', async () => {
  const htmlDoc = await (async () => {
    const res = await alice.post('/documents').field('_csrf', alice.csrf)
      .attach('file', Buffer.from('<script>alert(document.cookie)</script>'), { filename: 'x.html', contentType: 'text/html' });
    return res.headers.location.match(/\/documents\/([0-9a-f-]{36})/)[1];
  })();
  const v = await alice.get(`/documents/${htmlDoc}/view`);
  assert.equal(v.status, 415);
  const d = await alice.get(`/documents/${htmlDoc}/download`);
  assert.equal(d.headers['content-type'], 'application/octet-stream');
  assert.match(d.headers['content-security-policy'], /sandbox/);
  assert.equal(d.headers['x-content-type-options'], 'nosniff');
});

test('a filename with markup is escaped in pages', async () => {
  const res = await alice.post('/documents').field('_csrf', alice.csrf)
    .attach('file', Buffer.from('x'), { filename: '<img src=x onerror=alert(1)>.txt', contentType: 'text/plain' });
  const id = res.headers.location.match(/\/documents\/([0-9a-f-]{36})/)[1];
  const page = await alice.get(`/documents/${id}`);
  assert.ok(!page.text.includes('<img src=x'));
  assert.ok(page.text.includes('&lt;img src=x'));
});
