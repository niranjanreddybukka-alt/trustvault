import express from 'express';
import { pool, tx } from '../db.js';
import { appendAudit, verifyChain } from '../lib/audit.js';
import { resolveAccess, can, isUuid } from '../lib/authz.js';
import { html } from '../lib/html.js';
import { page, fmtTime } from '../views/layout.js';

export const auditRouter = express.Router();

// Read-only by design: this router only has GET routes and the SQL here is only SELECT.

function table(rows) {
  if (rows.length === 0) return html`<p class="empty">No entries.</p>`;
  return html`<table class="audit"><thead><tr>
      <th>#</th><th>When</th><th>Who</th><th>Action</th><th>Result</th><th>Document</th><th>Detail</th><th>Hash</th>
    </tr></thead><tbody>
    ${rows.map((r) => html`<tr class="${r.outcome}">
      <td>${r.seq}</td>
      <td class="nowrap">${fmtTime(r.occurred_at)}</td>
      <td>${r.actor_email ?? '—'}</td>
      <td>${r.action}</td>
      <td><span class="badge ${r.outcome}">${r.outcome}</span></td>
      <td>${r.document_name ?? r.visible_name ?? (r.document_id ? html`<span class="mono">${r.document_id.slice(0, 8)}…</span>` : '—')}</td>
      <td>${r.detail ?? ''}</td>
      <td class="mono" title="${r.hash}">${r.hash.slice(0, 10)}…</td></tr>`)}
    </tbody></table>`;
}

function chainBanner(v) {
  return v.ok
    ? html`<p class="flash ok">Chain verified: ${v.count} entries, every hash links to the one before. Nothing has been altered or removed.</p>`
    : html`<p class="flash error">Tamper detected at entry #${v.brokenAt}: ${v.reason}.</p>`;
}

auditRouter.get('/audit', async (req, res, next) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const { rows } = isAdmin
      ? await pool.query(
        `SELECT a.*, d.filename AS visible_name FROM audit_log a
           LEFT JOIN documents d ON d.id = a.document_id ORDER BY a.seq DESC LIMIT 1000`,
      )
      : await pool.query(
        // Events on documents I own, plus things I did myself. Denied rows store no name (so a
        // prober can't learn it); the join puts the name back only for the document's owner.
        `SELECT a.*, d.filename AS visible_name FROM audit_log a
           LEFT JOIN documents d ON d.id = a.document_id AND d.owner_id = $1
          WHERE a.doc_owner_id = $1 OR a.actor_id = $1 ORDER BY a.seq DESC LIMIT 1000`,
        [req.user.id],
      );
    const v = await verifyChain(pool);
    res.send(page({ active: 'audit',
      title: 'Audit trail',
      user: req.user,
      csrfToken: req.csrfToken,
      body: html`<section class="card wide">
        <h1>Audit trail ${isAdmin ? html`<span class="badge">all users</span>` : ''}</h1>
        <p class="hint">${isAdmin ? 'Every recorded event.' : 'Events on documents you own, and actions you took.'}
          Append-only: entries can't be edited or deleted, by the app or by the database.</p>
        ${chainBanner(v)}
        ${table(rows)}
      </section>`,
    }));
  } catch (err) {
    next(err);
  }
});

auditRouter.get('/documents/:id/audit', async (req, res, next) => {
  try {
    const { doc, level } = await resolveAccess(pool, req.user, req.params.id);
    if (!can(level, 'manage')) {
      await tx((c) => appendAudit(c, {
        actor: req.user, action: 'audit.read', outcome: 'denied', document: doc,
        documentId: doc ? null : isUuid(req.params.id) ? req.params.id : null,
      }));
      return res.status(404).send(page({ active: 'audit',
        title: 'Not found', user: req.user, csrfToken: req.csrfToken,
        body: html`<section class="card"><h1>Document not found</h1><p>It doesn't exist, or you don't have access to it.</p></section>`,
      }));
    }
    const { rows } = await pool.query(
      'SELECT *, $2::text AS visible_name FROM audit_log WHERE document_id = $1 ORDER BY seq DESC',
      [doc.id, doc.filename],
    );
    const v = await verifyChain(pool);
    res.send(page({ active: 'audit',
      title: `Audit · ${doc.filename}`,
      user: req.user,
      csrfToken: req.csrfToken,
      body: html`<p><a href="/documents/${doc.id}">← ${doc.filename}</a></p>
        <section class="card wide"><h1>Audit trail: ${doc.filename}</h1>${chainBanner(v)}${table(rows)}</section>`,
    }));
  } catch (err) {
    next(err);
  }
});

auditRouter.get('/audit/verify', async (_req, res, next) => {
  try {
    res.json(await verifyChain(pool));
  } catch (err) {
    next(err);
  }
});
