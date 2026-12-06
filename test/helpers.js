// Test helpers. Tests hit a real Postgres (TEST_DATABASE_URL) through the real HTTP app.
import request from 'supertest';
import { pool } from '../src/db.js';
import { migrate } from '../scripts/migrate.js';
import { createApp } from '../src/app.js';

if (!/_test(\?|$)/.test(process.env.DATABASE_URL || '')) {
  throw new Error('Refusing to run: DATABASE_URL must point at a *_test database (it gets wiped).');
}

export const app = createApp();
export { pool };

export async function resetDb() {
  await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
  await migrate(pool);
}

export const PASSWORD = 'correct horse battery';

/** A logged-in browser-like client. */
export async function user(email) {
  const agent = request.agent(app);
  const res = await agent.post('/signup').type('form').send({ email, password: PASSWORD });
  if (res.status !== 302) throw new Error(`signup failed for ${email}: ${res.status}`);
  agent.email = email;
  agent.csrf = await csrfOf(agent);
  agent.id = (await pool.query('SELECT id FROM users WHERE email = $1', [email])).rows[0].id;
  return agent;
}

export async function csrfOf(agent) {
  const page = await agent.get('/documents');
  const m = page.text.match(/name="_csrf" value="([^"]+)"/);
  if (!m) throw new Error('no csrf token on page');
  return m[1];
}

export async function uploadAs(agent, filename = 'secret.txt', content = 'TOP-SECRET-CONTENT', contentType = 'text/plain') {
  const res = await agent
    .post('/documents')
    .field('_csrf', agent.csrf)
    .attach('file', Buffer.from(content), { filename, contentType });
  if (res.status !== 303) throw new Error(`upload failed: ${res.status} ${res.text.slice(0, 200)}`);
  return res.headers.location.match(/\/documents\/([0-9a-f-]{36})/)[1];
}

export function share(agent, docId, email, permission) {
  return agent.post(`/documents/${docId}/shares`).type('form').send({ _csrf: agent.csrf, email, permission });
}

export function revoke(agent, docId, granteeId) {
  return agent.post(`/documents/${docId}/shares/${granteeId}/revoke`).type('form').send({ _csrf: agent.csrf });
}

export function del(agent, docId) {
  return agent.post(`/documents/${docId}/delete`).type('form').send({ _csrf: agent.csrf });
}

export async function auditCount() {
  return Number((await pool.query('SELECT count(*) FROM audit_log')).rows[0].count);
}

export async function lastAudit(n = 1) {
  return (await pool.query('SELECT * FROM audit_log ORDER BY seq DESC LIMIT $1', [n])).rows;
}

/** Binary-safe body as string, whatever content-type the server sent. */
export function bodyText(res) {
  if (Buffer.isBuffer(res.body)) return res.body.toString('utf8');
  return res.text ?? '';
}

export function binary(req) {
  return req.buffer(true).parse((res, cb) => {
    const chunks = [];
    res.on('data', (c) => chunks.push(c));
    res.on('end', () => cb(null, Buffer.concat(chunks)));
  });
}
