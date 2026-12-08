// Small progressive enhancements. Every page works without this file.
// Served from our own origin (CSP script-src 'self'); no inline handlers anywhere.

// Show / hide password.
for (const btn of document.querySelectorAll('.pw-toggle')) {
  const input = document.getElementById(btn.dataset.for);
  if (!input) continue;
  btn.hidden = false;
  btn.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    btn.textContent = show ? 'Hide' : 'Show';
    btn.setAttribute('aria-pressed', String(show));
    btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    input.focus();
  });
  // Never leave a password visible when the form is sent (or the page is restored from cache).
  input.form?.addEventListener('submit', () => { input.type = 'password'; });
}

// Upload box: show the chosen file's name, highlight while dragging.
for (const drop of document.querySelectorAll('.drop')) {
  const input = drop.querySelector('input[type=file]');
  const label = drop.querySelector('[data-file-name]');
  input.addEventListener('change', () => {
    const f = input.files[0];
    if (f && label) label.textContent = `${f.name} · ${(f.size / 1024 / 1024).toFixed(2)} MB, ready to upload`;
    drop.classList.toggle('has-file', Boolean(f));
  });
  for (const ev of ['dragenter', 'dragover']) drop.addEventListener(ev, () => drop.classList.add('dragging'));
  for (const ev of ['dragleave', 'drop']) drop.addEventListener(ev, () => drop.classList.remove('dragging'));
}

// No double submits: disable a form's buttons once it's been sent.
for (const form of document.querySelectorAll('form')) {
  form.addEventListener('submit', () => {
    setTimeout(() => form.querySelectorAll('button[type=submit], button:not([type])').forEach((b) => { b.disabled = true; }), 0);
  });
}
