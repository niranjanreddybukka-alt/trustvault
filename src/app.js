import express from 'express';
import helmet from 'helmet';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from './config.js';
import { pool } from './db.js';
import { loadSession } from './lib/sessions.js';
import { csrfProtection } from './lib/csrf.js';
import { authRouter, accountRouter } from './routes/auth.js';
import { documentsRouter } from './routes/documents.js';
import { auditRouter } from './routes/audit.js';
import { page } from './views/layout.js';
import { html } from './lib/html.js';

const here = path.dirname(fileURLToPath(import.meta.url));

function requireAuth(req, res, next) {
  if (req.user) return next();
  if (req.method === 'GET') return res.redirect('/login');
  return res.status(401).send('Log in first.');
}

export function createApp() {
  const app = express();
  app.set('trust proxy', config.trustProxy);
  app.disable('x-powered-by');

  app.use(helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        // Only our own static files (show/hide password, upload box, PDF viewer). No inline
        // scripts or event handlers, so injected markup still can't run code.
        scriptSrc: ["'self'"],
        scriptSrcAttr: ["'none'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        objectSrc: ["'none'"],
        baseUri: ["'none'"],
      },
    },
    strictTransportSecurity: config.isProd,
    // Not helmet's default 'no-referrer': with that, Chrome sends `Origin: null` on our own
    // form POSTs and the Origin check below would refuse every legitimate form. 'same-origin'
    // still sends nothing to other sites.
    referrerPolicy: { policy: 'same-origin' },
  }));
  app.use('/static', express.static(path.join(here, 'public'), { maxAge: '1h' }));
  app.use('/static/pdfjs', express.static(path.join(here, '..', 'node_modules', 'pdfjs-dist', 'build'), { maxAge: '1d' }));
  app.use(express.urlencoded({ extended: false, limit: '20kb' }));

  app.get('/healthz', async (_req, res) => {
    await pool.query('SELECT 1');
    res.json({ ok: true });
  });

  app.use(loadSession);
  app.use(csrfProtection);

  app.get('/', (req, res) => res.redirect(req.user ? '/documents' : '/login'));
  app.use(authRouter);
  app.use(requireAuth);
  // Pages that show who you are or what you can access must never be cached.
  app.use((_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  app.use(accountRouter);
  app.use(documentsRouter);
  app.use(auditRouter);

  app.use((req, res) => {
    res.status(404).send(page({
      title: 'Not found', user: req.user, csrfToken: req.csrfToken,
      body: html`<section class="card"><h1>Not found</h1><p><a href="/">Home</a></p></section>`,
    }));
  });

  // Never leak stack traces or SQL to the client.
  app.use((err, req, res, _next) => {
    console.error(err);
    res.status(500).send(page({
      title: 'Error', user: req.user, csrfToken: req.csrfToken,
      body: html`<section class="card"><h1>Something went wrong</h1><p>The request was not completed.</p></section>`,
    }));
  });

  return app;
}
