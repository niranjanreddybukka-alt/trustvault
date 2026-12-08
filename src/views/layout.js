import { html } from '../lib/html.js';

// Changes on every deploy/restart so browsers never keep a stale stylesheet or script.
const ASSET_VERSION = Date.now().toString(36);

const LOGO = html`<svg class="logo" viewBox="0 0 32 32" aria-hidden="true">
  <defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6366f1"/><stop offset="1" stop-color="#06b6d4"/></linearGradient></defs>
  <path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7L16 2Z" fill="url(#lg)"/>
  <circle cx="16" cy="14" r="3.2" fill="#fff"/><path d="M14.6 16.5h2.8l.9 6h-4.6l.9-6Z" fill="#fff"/>
</svg>`;

function head(title) {
  return html`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title} · TrustVault</title>
  <link rel="stylesheet" href="/static/app.css?v=${ASSET_VERSION}">
  <script src="/static/ui.js?v=${ASSET_VERSION}" defer></script>
</head>`;
}

const flashBox = (flash) => (flash ? html`<p class="flash ${flash.type}" role="${flash.type === 'error' ? 'alert' : 'status'}">${flash.text}</p>` : '');

const NAV = [
  ['documents', '/documents', 'My documents'],
  ['audit', '/audit', 'Audit trail'],
  ['account', '/account', 'Account'],
];

/** Signed-in pages: top bar + content column. */
export function page({ title, user, csrfToken, flash, body, active }) {
  return html`${head(title)}
<body>
  <header class="top">
    <a class="brand" href="/">${LOGO}<span>TrustVault</span></a>
    ${user
      ? html`<nav aria-label="Main">
          ${NAV.map(([key, href, label]) => html`<a href="${href}" class="${active === key ? 'active' : ''}" ${active === key ? html`aria-current="page"` : ''}>${label}</a>`)}
          <span class="who" title="${user.email}"><span class="avatar" aria-hidden="true">${user.email.slice(0, 1).toUpperCase()}</span><span class="who-email">${user.email}</span>${user.role === 'admin' ? html` <span class="badge admin">admin</span>` : ''}</span>
          <form method="post" action="/logout" class="inline">
            <input type="hidden" name="_csrf" value="${csrfToken}">
            <button class="ghost small">Log out</button>
          </form>
        </nav>`
      : html`<nav aria-label="Main"><a href="/login">Log in</a><a class="button small" href="/signup">Sign up</a></nav>`}
  </header>
  <main>
    ${flashBox(flash)}
    ${body}
  </main>
  <footer class="foot">Private by default · access checked on every request · every action recorded in a tamper-evident log</footer>
</body>
</html>`.toString();
}

/** Logged-out pages (log in, sign up, password reset): brand panel + form card. */
export function authPage({ title, heading, sub, flash, body }) {
  return html`${head(title)}
<body class="auth">
  <div class="auth-wrap">
    <aside class="auth-brand">
      <a class="brand light" href="/">${LOGO}<span>TrustVault</span></a>
      <h2>Share documents with people you choose. Take access back in an instant.</h2>
      <ul class="perks">
        <li><strong>Private by default.</strong> Nobody sees a file until you share it.</li>
        <li><strong>View or download.</strong> You pick the level for each person.</li>
        <li><strong>Revoke instantly.</strong> Access ends on their very next click.</li>
        <li><strong>Tamper-evident audit.</strong> Every view, share and refusal is logged.</li>
      </ul>
    </aside>
    <main class="auth-main">
      <section class="auth-card">
        <h1>${heading}</h1>
        ${sub ? html`<p class="sub">${sub}</p>` : ''}
        ${flashBox(flash)}
        ${body}
      </section>
    </main>
  </div>
</body>
</html>`.toString();
}

export const csrfField = (token) => html`<input type="hidden" name="_csrf" value="${token}">`;

/** Password input with a show/hide button (the button is revealed by ui.js; without JS it stays hidden). */
export function passwordField({ name = 'password', label = 'Password', autocomplete, minlength, hint, id }) {
  const fid = id || `f-${name}`;
  return html`<div class="field">
    <label for="${fid}">${label}</label>
    <div class="pw">
      <input type="password" id="${fid}" name="${name}" required maxlength="200" ${minlength ? html`minlength="${minlength}"` : ''} autocomplete="${autocomplete}">
      <button type="button" class="pw-toggle" data-for="${fid}" aria-controls="${fid}" aria-pressed="false" aria-label="Show password" hidden>Show</button>
    </div>
    ${hint ? html`<p class="hint">${hint}</p>` : ''}
  </div>`;
}

export function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export const fmtTime = (d) => new Date(d).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
