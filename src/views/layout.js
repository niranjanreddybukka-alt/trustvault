import { html } from '../lib/html.js';

// Changes on every deploy/restart so browsers never keep a stale stylesheet.
const ASSET_VERSION = Date.now().toString(36);

export function page({ title, user, csrfToken, flash, body }) {
  return html`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title} · TrustVault</title>
  <link rel="stylesheet" href="/static/app.css?v=${ASSET_VERSION}">
</head>
<body>
  <header class="top">
    <a class="brand" href="/">TrustVault</a>
    ${user
      ? html`<nav>
          <a href="/documents">My documents</a>
          <a href="/audit">Audit trail</a>
          <span class="who">${user.email}${user.role === 'admin' ? html` <span class="badge">admin</span>` : ''}</span>
          <form method="post" action="/logout" class="inline">
            <input type="hidden" name="_csrf" value="${csrfToken}">
            <button class="link">Log out</button>
          </form>
        </nav>`
      : html`<nav><a href="/login">Log in</a><a href="/signup">Sign up</a></nav>`}
  </header>
  <main>
    ${flash ? html`<p class="flash ${flash.type}">${flash.text}</p>` : ''}
    ${body}
  </main>
</body>
</html>`.toString();
}

export const csrfField = (token) => html`<input type="hidden" name="_csrf" value="${token}">`;

export function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export const fmtTime = (d) => new Date(d).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
