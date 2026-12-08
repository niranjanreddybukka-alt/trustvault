import express from 'express';
import multer from 'multer';
import crypto from 'node:crypto';
import contentDisposition from 'content-disposition';
import { pool, tx } from '../db.js';
import { config } from '../config.js';
import { appendAudit } from '../lib/audit.js';
import { resolveAccess, can, isUuid } from '../lib/authz.js';
import { html } from '../lib/html.js';
import { page, csrfField, fmtBytes, fmtTime } from '../views/layout.js';
import { csrfOk } from '../lib/csrf.js';

export const documentsRouter = express.Router();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: config.maxUploadBytes, files: 1, fields: 5 },
}).single('file');

// Types we are willing to show in the browser, and how. Never HTML/SVG: those can run script.
// Everything else has no preview (people with download rights can still download it).
const PREVIEW_KIND = {
  'application/pdf': 'pdf',
  'image/png': 'image',
  'image/jpeg': 'image',
  'image/gif': 'image',
  'image/webp': 'image',
  'text/plain': 'text',
  'text/csv': 'text',
  'text/markdown': 'text',
  'application/json': 'text',
};

const OK_MESSAGES = {
  uploaded: 'Uploaded. Only you can see it until you share it.',
  shared: 'Access granted.',
  revoked: 'Access revoked. It stopped working immediately.',
  deleted: 'Document deleted.',
  welcome: 'Welcome to TrustVault! Upload your first document: it stays private until you share it.',
  reset: 'Password changed. You’re logged in here, and every other session was signed out.',
};

// Small coloured label from the file extension (display only; access never depends on it).
function fileBadge(name) {
  const ext = (String(name).match(/\.([a-z0-9]{1,5})$/i)?.[1] || 'file').toLowerCase();
  const kind = ext === 'pdf' ? 'pdf'
    : ['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'heic'].includes(ext) ? 'img'
      : ['txt', 'md', 'csv', 'json', 'log'].includes(ext) ? 'txt'
        : ['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt'].includes(ext) ? 'office' : 'other';
  return html`<span class="ft ft-${kind}" aria-hidden="true">${ext.slice(0, 4)}</span>`;
}
const docLink = (d) => html`<a class="doc" href="/documents/${d.id}">${fileBadge(d.filename)}<span class="doc-name">${d.filename}</span></a>`;

function cleanFilename(raw) {
  // multer hands us the multipart filename as latin1; most browsers send UTF-8.
  let name = Buffer.from(String(raw || ''), 'latin1').toString('utf8');
  name = name.replace(/[\\/]/g, '_').replace(/[\u0000-\u001f\u007f]/g, '').trim();
  return (name || 'untitled').slice(0, 200);
}

function cleanMime(raw) {
  const m = String(raw || '').toLowerCase();
  return /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(m) ? m : 'application/octet-stream';
}

// A refused request looks exactly like a missing document (404), so ids can't be probed.
function notFound(req, res) {
  res.status(404).send(page({ active: 'documents',
    title: 'Not found',
    user: req.user,
    csrfToken: req.csrfToken,
    body: html`<section class="card"><h1>Document not found</h1>
      <p>It doesn't exist, or you don't have access to it.</p><p><a href="/documents">Back to my documents</a></p></section>`,
  }));
}

async function logDenied(c, req, action, doc, documentId, detail) {
  await appendAudit(c, {
    actor: req.user,
    action,
    outcome: 'denied',
    document: doc,
    documentId: doc ? null : isUuid(documentId) ? documentId : null,
    detail: detail ?? (doc || isUuid(documentId) ? null : `bad id: ${String(documentId).slice(0, 60)}`),
  });
}

// ---------- list ----------

documentsRouter.get('/documents', async (req, res, next) => {
  try {
    const owned = await pool.query(
      `SELECT d.id, d.filename, d.size_bytes, d.created_at,
              (SELECT count(*) FROM shares s WHERE s.document_id = d.id)::int AS share_count
         FROM documents d WHERE d.owner_id = $1 ORDER BY d.created_at DESC`,
      [req.user.id],
    );
    const shared = await pool.query(
      `SELECT d.id, d.filename, d.size_bytes, s.permission, s.created_at, u.email AS owner_email
         FROM shares s JOIN documents d ON d.id = s.document_id JOIN users u ON u.id = d.owner_id
        WHERE s.grantee_id = $1 ORDER BY s.created_at DESC`,
      [req.user.id],
    );
    const all = req.user.role === 'admin'
      ? (await pool.query(
        `SELECT d.id, d.filename, d.size_bytes, d.created_at, u.email AS owner_email
           FROM documents d JOIN users u ON u.id = d.owner_id
          WHERE d.owner_id <> $1 ORDER BY d.created_at DESC LIMIT 200`,
        [req.user.id],
      )).rows
      : null;

    const ok = OK_MESSAGES[req.query.ok];
    res.send(page({ active: 'documents',
      title: 'My documents',
      user: req.user,
      csrfToken: req.csrfToken,
      flash: ok ? { type: 'ok', text: ok } : null,
      body: html`
        <div class="page-head">
          <div><h1>My documents</h1>
            <p class="sub">${owned.rows.length} owned · ${owned.rows.filter((d) => d.share_count > 0).length} shared by you · ${shared.rows.length} shared with you</p></div>
        </div>
        <section class="card">
          <form method="post" action="/documents" enctype="multipart/form-data" class="upload">
            ${csrfField(req.csrfToken)}
            <label class="drop">
              <input type="file" name="file" required>
              <span class="drop-icon" aria-hidden="true">⇪</span>
              <span class="drop-text"><strong>Choose a file</strong> or drag it here</span>
              <span class="drop-hint" data-file-name>Up to ${fmtBytes(config.maxUploadBytes)} · private to you until you share it</span>
            </label>
            <button type="submit">Upload</button>
          </form>
        </section>
        <section class="card">
          <h2>Documents I own</h2>
          ${owned.rows.length === 0 ? html`<div class="empty-state"><p><strong>No documents yet.</strong></p><p class="hint">Upload one above. Nobody else can see it until you share it.</p></div>` : html`
          <table class="list"><thead><tr><th>Name</th><th>Size</th><th>Access</th><th>Uploaded</th></tr></thead><tbody>
            ${owned.rows.map((d) => html`<tr>
              <td>${docLink(d)}</td>
              <td class="nowrap">${fmtBytes(d.size_bytes)}</td>
              <td>${d.share_count === 0 ? html`<span class="badge muted">private</span>` : html`<span class="badge shared">${d.share_count} ${d.share_count === 1 ? 'person' : 'people'}</span>`}</td>
              <td class="nowrap muted">${fmtTime(d.created_at)}</td></tr>`)}
          </tbody></table>`}
        </section>
        <section class="card">
          <h2>Shared with me</h2>
          ${shared.rows.length === 0 ? html`<div class="empty-state"><p><strong>Nothing shared with you yet.</strong></p><p class="hint">When someone shares a document with ${req.user.email}, it appears here.</p></div>` : html`
          <table class="list"><thead><tr><th>Name</th><th>Owner</th><th>Your access</th><th>Size</th></tr></thead><tbody>
            ${shared.rows.map((d) => html`<tr>
              <td>${docLink(d)}</td>
              <td class="muted">${d.owner_email}</td>
              <td><span class="badge ${d.permission}">${d.permission}</span></td>
              <td class="nowrap">${fmtBytes(d.size_bytes)}</td></tr>`)}
          </tbody></table>`}
        </section>
        ${all ? html`<section class="card">
          <h2>All other documents <span class="badge admin">admin</span></h2>
          ${all.length === 0 ? html`<p class="empty">None.</p>` : html`
          <table class="list"><thead><tr><th>Name</th><th>Owner</th><th>Size</th></tr></thead><tbody>
            ${all.map((d) => html`<tr><td>${docLink(d)}</td><td class="muted">${d.owner_email}</td><td class="nowrap">${fmtBytes(d.size_bytes)}</td></tr>`)}
          </tbody></table>`}
        </section>` : ''}`,
    }));
  } catch (err) {
    next(err);
  }
});

// ---------- upload ----------

documentsRouter.post('/documents', (req, res, next) => {
  upload(req, res, async (err) => {
    try {
      // Multipart bodies are only parsed here, so the CSRF check runs here too.
      if (!csrfOk(req)) return res.status(403).send('Invalid or missing CSRF token.');
      if (err) {
        const msg = err.code === 'LIMIT_FILE_SIZE' ? `File is larger than ${fmtBytes(config.maxUploadBytes)}.` : 'Upload failed.';
        return res.status(err.code === 'LIMIT_FILE_SIZE' ? 413 : 400).send(page({ active: 'documents',
          title: 'Upload failed', user: req.user, csrfToken: req.csrfToken,
          flash: { type: 'error', text: msg }, body: html`<p><a href="/documents">Back</a></p>`,
        }));
      }
      if (!req.file || req.file.size === 0) {
        return res.status(400).send(page({ active: 'documents',
          title: 'Upload failed', user: req.user, csrfToken: req.csrfToken,
          flash: { type: 'error', text: 'Choose a non-empty file.' }, body: html`<p><a href="/documents">Back</a></p>`,
        }));
      }
      const filename = cleanFilename(req.file.originalname);
      const mime = cleanMime(req.file.mimetype);
      const sha = crypto.createHash('sha256').update(req.file.buffer).digest('hex');

      const doc = await tx(async (c) => {
        // owner_id comes from the session, never from the request body.
        const ins = await c.query(
          `INSERT INTO documents (owner_id, filename, mime_type, size_bytes, sha256, content)
           VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, owner_id, filename`,
          [req.user.id, filename, mime, req.file.size, sha, req.file.buffer],
        );
        await appendAudit(c, { actor: req.user, action: 'upload', document: ins.rows[0], detail: `${req.file.size} bytes, sha256 ${sha.slice(0, 16)}…` });
        return ins.rows[0];
      });
      res.redirect(303, `/documents/${doc.id}?ok=uploaded`);
    } catch (e) {
      next(e);
    }
  });
});

// ---------- detail ----------

async function renderDetail(req, res, { status = 200, flash = null, shareEmail = '' } = {}) {
  const { doc, level } = await resolveAccess(pool, req.user, req.params.id);
  if (!can(level, 'view')) {
    await tx((c) => logDenied(c, req, 'open', doc, req.params.id));
    return notFound(req, res);
  }
  const owner = (await pool.query('SELECT email FROM users WHERE id = $1', [doc.owner_id])).rows[0];
  const manage = can(level, 'manage');
  const shares = manage
    ? (await pool.query(
      `SELECT s.grantee_id, s.permission, s.created_at, u.email
         FROM shares s JOIN users u ON u.id = s.grantee_id
        WHERE s.document_id = $1 ORDER BY u.email`,
      [doc.id],
    )).rows
    : [];
  const ok = OK_MESSAGES[req.query.ok];
  const previewable = Boolean(PREVIEW_KIND[doc.mime_type]);

  res.status(status).send(page({ active: 'documents',
    title: doc.filename,
    user: req.user,
    csrfToken: req.csrfToken,
    flash: flash || (ok ? { type: 'ok', text: ok } : null),
    body: html`
      <p class="crumb"><a href="/documents">← My documents</a></p>
      <section class="card">
        <h1 class="doc-title">${fileBadge(doc.filename)}<span>${doc.filename}</span></h1>
        <dl class="meta">
          <dt>Owner</dt><dd>${owner?.email}</dd>
          <dt>Your access</dt><dd><span class="badge ${level}">${level}</span></dd>
          <dt>Type</dt><dd>${doc.mime_type}</dd>
          <dt>Size</dt><dd>${fmtBytes(doc.size_bytes)}</dd>
          <dt>SHA-256</dt><dd class="mono">${doc.sha256}</dd>
          <dt>Uploaded</dt><dd>${fmtTime(doc.created_at)}</dd>
        </dl>
        <div class="row">
          ${previewable
            ? html`<a class="button" href="/documents/${doc.id}/view">View</a>`
            : html`<span class="hint">No in-browser preview for this file type.</span>`}
          ${can(level, 'download') ? html`<a class="button secondary" href="/documents/${doc.id}/download">Download</a>` : ''}
        </div>
      </section>
      ${manage ? html`
      <section class="card">
        <h2>Sharing</h2>
        ${shares.length === 0 ? html`<p class="empty">Private: nobody else can open this.</p>` : html`
        <table><thead><tr><th>Person</th><th>Access</th><th>Since</th><th></th></tr></thead><tbody>
          ${shares.map((s) => html`<tr>
            <td>${s.email}</td><td><span class="badge ${s.permission}">${s.permission}</span></td><td>${fmtTime(s.created_at)}</td>
            <td><form method="post" action="/documents/${doc.id}/shares/${s.grantee_id}/revoke" class="inline">
              ${csrfField(req.csrfToken)}<button class="danger small">Revoke</button></form></td></tr>`)}
        </tbody></table>`}
        <form method="post" action="/documents/${doc.id}/shares" class="row">
          ${csrfField(req.csrfToken)}
          <input type="email" name="email" value="${shareEmail}" placeholder="Their TrustVault email, e.g. colleague@example.com" aria-label="Email of the person to share with" required maxlength="254">
          <select name="permission"><option value="view">Can view</option><option value="download">Can download</option></select>
          <button type="submit">Share</button>
        </form>
        <p class="hint">They must already have a TrustVault account. Nothing is emailed: they’ll find it under “Shared with me”. Sharing again with the same person changes their level.</p>
      </section>
      <section class="card">
        <h2>Owner actions</h2>
        <div class="row">
          <a class="button secondary" href="/documents/${doc.id}/audit">Audit trail for this document</a>
          <a class="button danger" href="/documents/${doc.id}/delete">Delete document…</a>
        </div>
      </section>` : ''}`,
  }));
}

documentsRouter.get('/documents/:id', async (req, res, next) => {
  try {
    await renderDetail(req, res);
  } catch (err) {
    next(err);
  }
});

// ---------- view / download ----------
//
// Rule for the audit trail: an entry is written whenever document CONTENT leaves the
// server (or someone is refused it). Pages that only show metadata are not "access".
//
// "View" never hands the browser a file it would save: text is rendered into our own
// page, images go in an <img>, PDFs are drawn onto <canvas> by PDF.js. Only
// /download sends an attachment.

const SECURE_FILE_HEADERS = {
  'Cache-Control': 'no-store, private',
  // Uploaded bytes are untrusted: even if a browser sniffs them, no script, no same-origin powers.
  'Content-Security-Policy': "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

/** Check access and write the audit entry in one transaction. Returns the doc, or null if refused. */
async function authorizeContent(req, action, { withContent = true } = {}) {
  return tx(async (c) => {
    const { doc, level } = await resolveAccess(c, req.user, req.params.id, { withContent, lockShare: true });
    if (!can(level, action)) {
      await logDenied(c, req, action, doc, req.params.id, doc && level ? `has ${level} only` : null);
      return null;
    }
    await appendAudit(c, { actor: req.user, action, document: doc, detail: level === 'admin' ? 'as admin' : null });
    return doc;
  });
}

function viewerPage(req, res, doc, inner, { pdf = false } = {}) {
  if (pdf) {
    // The PDF viewer page alone may run our own (same-origin, static) scripts.
    res.set('Content-Security-Policy', [
      "default-src 'none'", "script-src 'self'", "worker-src 'self'", "connect-src 'self'",
      "img-src 'self' blob: data:", "font-src 'self' data:", "style-src 'self'",
      "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self'",
    ].join('; '));
  }
  res.send(page({ active: 'documents',
    title: `View · ${doc.filename}`,
    user: req.user,
    csrfToken: req.csrfToken,
    body: html`<p><a href="/documents/${doc.id}">← ${doc.filename}</a></p>
      <section class="card viewer"><h1>${doc.filename}</h1>${inner}</section>
      ${pdf ? html`<script type="module" src="/static/pdf-viewer.js"></script>` : ''}`,
  }));
}

documentsRouter.get('/documents/:id/view', async (req, res, next) => {
  try {
    // Peek at the type first (metadata only) to decide how to render.
    const { doc: meta, level } = await resolveAccess(pool, req.user, req.params.id);
    if (!can(level, 'view')) {
      await tx((c) => logDenied(c, req, 'view', meta, req.params.id, meta && level ? `has ${level} only` : null));
      return notFound(req, res);
    }
    const kind = PREVIEW_KIND[meta.mime_type];
    if (!kind) {
      return res.status(415).send(page({ active: 'documents',
        title: 'No preview', user: req.user, csrfToken: req.csrfToken,
        body: html`<section class="card"><h1>No preview</h1><p>This file type can't be shown in the browser.</p>
          <p><a href="/documents/${meta.id}">Back</a></p></section>`,
      }));
    }
    if (kind === 'text') {
      // Content is embedded in the page, so this request is the access: check + log now.
      const doc = await authorizeContent(req, 'view');
      if (!doc) return notFound(req, res);
      return viewerPage(req, res, doc, html`<pre class="doc-text">${doc.content.toString('utf8')}</pre>`);
    }
    // Images and PDFs: the page is a frame; the bytes come from /raw, which checks + logs.
    const src = `/documents/${meta.id}/raw`;
    if (kind === 'image') return viewerPage(req, res, meta, html`<img class="doc-image" src="${src}" alt="${meta.filename}">`);
    return viewerPage(req, res, meta, html`<div id="pdf" data-src="${src}"><p class="hint">Loading…</p></div>`, { pdf: true });
  } catch (err) {
    next(err);
  }
});

// Raw bytes for the in-page image/PDF viewer. Needs 'view'. A direct visit (address bar,
// link) is sent to the viewer page instead, so the browser never offers to save it.
// (This is a UX guard, not the security boundary — the permission check is.)
documentsRouter.get('/documents/:id/raw', async (req, res, next) => {
  try {
    if (req.get('sec-fetch-mode') === 'navigate') return res.redirect(303, `/documents/${req.params.id}/view`);
    const doc = await authorizeContent(req, 'view');
    if (!doc) return notFound(req, res);
    const kind = PREVIEW_KIND[doc.mime_type];
    if (kind !== 'image' && kind !== 'pdf') return res.status(415).send('Not previewable.');
    res.set(SECURE_FILE_HEADERS);
    res.type(doc.mime_type);
    res.set('Content-Disposition', contentDisposition(doc.filename, { type: 'inline' }));
    res.send(doc.content);
  } catch (err) {
    next(err);
  }
});

documentsRouter.get('/documents/:id/download', async (req, res, next) => {
  try {
    const doc = await authorizeContent(req, 'download');
    if (!doc) return notFound(req, res);
    res.set(SECURE_FILE_HEADERS);
    res.type('application/octet-stream');
    res.set('Content-Disposition', contentDisposition(doc.filename, { type: 'attachment' }));
    res.send(doc.content);
  } catch (err) {
    next(err);
  }
});

// ---------- share / revoke / delete (owner or admin only) ----------

documentsRouter.post('/documents/:id/shares', async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const permission = String(req.body.permission || '');
    const result = await tx(async (c) => {
      const { doc, level } = await resolveAccess(c, req.user, req.params.id);
      if (!can(level, 'manage')) {
        await logDenied(c, req, 'share', doc, req.params.id, doc && level ? `has ${level} only` : null);
        return { denied: true };
      }
      if (!['view', 'download'].includes(permission)) return { error: 'Pick view or download.' };
      const grantee = (await c.query('SELECT id, email FROM users WHERE email = $1', [email])).rows[0];
      if (!grantee) return { error: 'No TrustVault account uses that email. Ask them to sign up first.' };
      if (grantee.id === doc.owner_id) return { error: 'The owner already has full access.' };

      const prev = (await c.query('SELECT permission FROM shares WHERE document_id=$1 AND grantee_id=$2 FOR UPDATE', [doc.id, grantee.id])).rows[0];
      if (prev?.permission === permission) return { error: `${grantee.email} already has ${permission} access.` };
      await c.query(
        `INSERT INTO shares (document_id, grantee_id, permission, granted_by) VALUES ($1,$2,$3,$4)
         ON CONFLICT (document_id, grantee_id) DO UPDATE SET permission = EXCLUDED.permission,
           granted_by = EXCLUDED.granted_by, created_at = now()`,
        [doc.id, grantee.id, permission, req.user.id],
      );
      await appendAudit(c, {
        actor: req.user,
        action: 'share',
        document: doc,
        detail: prev ? `${grantee.email}: ${prev.permission} → ${permission}` : `${grantee.email}: ${permission}`,
      });
      return { ok: true };
    });
    if (result.denied) return notFound(req, res);
    if (result.error) return renderDetail(req, res, { status: 400, flash: { type: 'error', text: result.error }, shareEmail: email });
    res.redirect(303, `/documents/${req.params.id}?ok=shared`);
  } catch (err) {
    next(err);
  }
});

documentsRouter.post('/documents/:id/shares/:granteeId/revoke', async (req, res, next) => {
  try {
    const result = await tx(async (c) => {
      const { doc, level } = await resolveAccess(c, req.user, req.params.id);
      if (!can(level, 'manage')) {
        await logDenied(c, req, 'revoke', doc, req.params.id, doc && level ? `has ${level} only` : null);
        return { denied: true };
      }
      if (!isUuid(req.params.granteeId)) return { error: 'That person has no access to revoke.' };
      // DELETE waits for any in-flight view/download holding FOR SHARE on this row.
      const del = await c.query(
        `DELETE FROM shares s USING users u
          WHERE s.document_id = $1 AND s.grantee_id = $2 AND u.id = s.grantee_id
          RETURNING s.permission, u.email`,
        [doc.id, req.params.granteeId],
      );
      if (!del.rows[0]) return { error: 'That person has no access to revoke.' };
      await appendAudit(c, { actor: req.user, action: 'revoke', document: doc, detail: `${del.rows[0].email}: ${del.rows[0].permission} removed` });
      return { ok: true };
    });
    if (result.denied) return notFound(req, res);
    if (result.error) return renderDetail(req, res, { status: 400, flash: { type: 'error', text: result.error } });
    res.redirect(303, `/documents/${req.params.id}?ok=revoked`);
  } catch (err) {
    next(err);
  }
});

// Confirmation step (no JavaScript on our pages, so no confirm() dialog). Shows metadata only.
documentsRouter.get('/documents/:id/delete', async (req, res, next) => {
  try {
    const { doc, level } = await resolveAccess(pool, req.user, req.params.id);
    if (!can(level, 'manage')) {
      await tx((c) => logDenied(c, req, 'open', doc, req.params.id, doc && level ? `has ${level} only` : null));
      return notFound(req, res);
    }
    const n = (await pool.query('SELECT count(*)::int AS n FROM shares WHERE document_id = $1', [doc.id])).rows[0].n;
    res.send(page({ active: 'documents',
      title: `Delete ${doc.filename}`,
      user: req.user,
      csrfToken: req.csrfToken,
      body: html`<section class="card narrow">
        <h1>Delete “${doc.filename}”?</h1>
        <p>This removes the file for good${n ? ` and ends access for ${n} ${n === 1 ? 'person' : 'people'}` : ''}.
          The audit trail keeps its record of the document.</p>
        <div class="row">
          <form method="post" action="/documents/${doc.id}/delete" class="inline">
            ${csrfField(req.csrfToken)}<button class="danger">Yes, delete it</button></form>
          <a class="button secondary" href="/documents/${doc.id}">Cancel</a>
        </div>
      </section>`,
    }));
  } catch (err) {
    next(err);
  }
});

documentsRouter.post('/documents/:id/delete', async (req, res, next) => {
  try {
    const result = await tx(async (c) => {
      const { doc, level } = await resolveAccess(c, req.user, req.params.id);
      if (!can(level, 'manage')) {
        await logDenied(c, req, 'delete', doc, req.params.id, doc && level ? `has ${level} only` : null);
        return { denied: true };
      }
      const shareCount = (await c.query('SELECT count(*)::int AS n FROM shares WHERE document_id = $1', [doc.id])).rows[0].n;
      await appendAudit(c, { actor: req.user, action: 'delete', document: doc, detail: `${shareCount} share(s) removed with it${level === 'admin' ? '; as admin' : ''}` });
      await c.query('DELETE FROM documents WHERE id = $1', [doc.id]); // shares cascade
      return { ok: true };
    });
    if (result.denied) return notFound(req, res);
    res.redirect(303, '/documents?ok=deleted');
  } catch (err) {
    next(err);
  }
});
