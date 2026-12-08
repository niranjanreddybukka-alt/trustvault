// Forgot / reset / change password. These are account-takeover paths, so they get the
// same treatment as the five guarantees: every way it could go wrong has a test.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { app, pool, resetDb, user, PASSWORD } from './helpers.js';
import { outbox } from '../src/lib/mailer.js';
import { config } from '../src/config.js';

let alice;
const NEW_PW = 'a brand new passphrase';

before(async () => {
  await resetDb();
  alice = await user('alice@example.com');
});
after(() => pool.end());
beforeEach(async () => {
  outbox.length = 0;
  await pool.query('DELETE FROM password_resets');
});

const forgot = (email, agent = request(app)) => agent.post('/forgot').type('form').send({ email });
const linkIn = (mail) => mail.text.match(/https?:\/\/\S+\/reset\/([A-Za-z0-9_-]{43})/);
const tokenFromOutbox = () => linkIn(outbox.at(-1))[1];
const login = (email, password) => request(app).post('/login').type('form').send({ email, password });
const resetWith = (token, password, confirm = password, agent = request(app)) =>
  agent.post(`/reset/${token}`).type('form').send({ password, confirm });

test('the reply is identical for a real and an unknown email; only the real one gets mail', async () => {
  const real = await forgot('alice@example.com');
  const fake = await forgot('nobody@example.com');
  assert.equal(real.status, 303);
  assert.equal(fake.status, 303);
  assert.equal(real.headers.location, fake.headers.location);
  await new Promise((r) => setImmediate(r));
  assert.equal(outbox.length, 1);
  assert.equal(outbox[0].to, 'alice@example.com');
});

test('the emailed link uses the configured app URL, never the request Host header', async () => {
  await forgot('alice@example.com').set('Host', 'evil.example');
  await new Promise((r) => setImmediate(r));
  const m = linkIn(outbox[0]);
  assert.ok(m, 'mail contains a reset link');
  assert.ok(outbox[0].text.includes(`${config.appUrl}/reset/`));
  assert.ok(!outbox[0].text.includes('evil.example'));
});

test('only a hash of the token is stored', async () => {
  await forgot('alice@example.com');
  await new Promise((r) => setImmediate(r));
  const token = tokenFromOutbox();
  const { rows } = await pool.query('SELECT token_hash FROM password_resets');
  assert.equal(rows.length, 1);
  assert.notEqual(rows[0].token_hash, token);
  assert.ok(!JSON.stringify(rows).includes(token));
});

test('a valid link changes the password, signs out every old session, and is single-use', async () => {
  const other = await login('alice@example.com', PASSWORD); // a second device
  const otherCookie = other.headers['set-cookie'];
  await forgot('alice@example.com');
  await new Promise((r) => setImmediate(r));
  const token = tokenFromOutbox();

  const page = await request(app).get(`/reset/${token}`);
  assert.equal(page.status, 200);
  assert.match(page.text, /Choose a new password/);
  assert.equal(page.headers['cache-control'], 'no-store');

  const done = await resetWith(token, NEW_PW);
  assert.equal(done.status, 303);
  assert.equal(done.headers.location, '/documents?ok=reset');

  assert.equal((await login('alice@example.com', PASSWORD)).status, 401, 'old password dead');
  assert.equal((await login('alice@example.com', NEW_PW)).status, 302, 'new password works');
  assert.equal((await alice.get('/documents')).status, 302, 'first device signed out');
  assert.equal((await request(app).get('/documents').set('Cookie', otherCookie)).status, 302, 'second device signed out');

  assert.equal((await request(app).get(`/reset/${token}`)).status, 404, 'link already used');
  assert.equal((await resetWith(token, 'yet another passphrase')).status, 404);

  const audit = (await pool.query("SELECT action, outcome, detail FROM audit_log WHERE action LIKE 'password.%' ORDER BY seq")).rows;
  assert.ok(audit.some((a) => a.action === 'password.reset.request' && a.outcome === 'success'));
  assert.ok(audit.some((a) => a.action === 'password.reset' && /session\(s\) signed out/.test(a.detail)));

  // Restore for later tests.
  alice = await (async () => {
    const r = await login('alice@example.com', NEW_PW);
    const agent = request.agent(app);
    agent.jar.setCookies(r.headers['set-cookie']);
    return agent;
  })();
});

test('an expired link is refused', async () => {
  await forgot('alice@example.com');
  await new Promise((r) => setImmediate(r));
  const token = tokenFromOutbox();
  await pool.query("UPDATE password_resets SET expires_at = now() - interval '1 second'");
  assert.equal((await request(app).get(`/reset/${token}`)).status, 404);
  assert.equal((await resetWith(token, 'expired attempt pass')).status, 404);
  assert.equal((await login('alice@example.com', NEW_PW)).status, 302, 'password unchanged');
});

test('mismatched or short passwords are rejected and the link stays usable', async () => {
  await forgot('alice@example.com');
  await new Promise((r) => setImmediate(r));
  const token = tokenFromOutbox();
  const mismatch = await resetWith(token, 'first passphrase ok', 'second passphrase ok');
  assert.equal(mismatch.status, 400);
  assert.match(mismatch.text, /don’t match/);
  assert.equal((await resetWith(token, 'short')).status, 400);
  assert.equal((await request(app).get(`/reset/${token}`)).status, 200, 'still usable');
});

test('made-up or malformed tokens are refused', async () => {
  for (const t of ['x', 'A'.repeat(43), '../../etc/passwd', 'A'.repeat(500)]) {
    assert.equal((await request(app).get(`/reset/${encodeURIComponent(t)}`)).status, 404, t);
  }
});

test('at most 3 reset emails per account per hour (no inbox flooding)', async () => {
  for (let i = 0; i < 5; i++) assert.equal((await forgot('alice@example.com')).status, 303);
  await new Promise((r) => setImmediate(r));
  assert.equal(outbox.length, 3);
  const denied = await pool.query("SELECT count(*)::int AS n FROM audit_log WHERE action = 'password.reset.request' AND outcome = 'denied'");
  assert.ok(denied.rows[0].n >= 2);
});

test('a cross-site POST to /forgot or /reset is refused', async () => {
  const r = await request(app).post('/forgot').set('Origin', 'https://evil.example').type('form').send({ email: 'alice@example.com' });
  assert.equal(r.status, 403);
  const r2 = await request(app).post(`/reset/${'A'.repeat(43)}`).set('Origin', 'null').type('form').send({ password: NEW_PW, confirm: NEW_PW });
  assert.equal(r2.status, 403);
});

test('change password needs the current one and signs out other devices', async () => {
  const csrf = (await alice.get('/account')).text.match(/name="_csrf" value="([^"]+)"/)[1];
  const other = await login('alice@example.com', NEW_PW);
  const wrong = await alice.post('/account/password').type('form').send({ _csrf: csrf, current: 'not my password', password: 'final passphrase here', confirm: 'final passphrase here' });
  assert.equal(wrong.status, 400);
  assert.match(wrong.text, /current password is wrong/);
  const noCsrf = await alice.post('/account/password').type('form').send({ current: NEW_PW, password: 'final passphrase here', confirm: 'final passphrase here' });
  assert.equal(noCsrf.status, 403);
  const ok = await alice.post('/account/password').type('form').send({ _csrf: csrf, current: NEW_PW, password: 'final passphrase here', confirm: 'final passphrase here' });
  assert.equal(ok.status, 303);
  assert.equal((await request(app).get('/documents').set('Cookie', other.headers['set-cookie'])).status, 302, 'other device signed out');
  assert.equal((await login('alice@example.com', 'final passphrase here')).status, 302);
});

test('pages run no inline script; the toggle and forgot link are present', async () => {
  const res = await request(app).get('/login');
  assert.match(res.headers['content-security-policy'], /script-src 'self'/);
  assert.match(res.headers['content-security-policy'], /script-src-attr 'none'/);
  assert.match(res.text, /href="\/forgot"/);
  assert.match(res.text, /class="pw-toggle"/);
  assert.doesNotMatch(res.text, /<script(?![^>]*\bsrc=)[^>]*>/, 'no inline <script>');
  assert.doesNotMatch(res.text, /\son[a-z]+=/i, 'no inline event handlers');
});
