// Outgoing email. Production uses Brevo's HTTPS API (Render's free tier blocks SMTP ports).
// Tests capture messages in `outbox`; local dev without a key prints them to the console.
import { config } from '../config.js';

export const outbox = [];

export function mailConfigured() {
  return Boolean(config.brevoApiKey && config.mailFrom);
}

/** Sends one email. Throws on failure; callers decide whether that matters. */
export async function sendMail({ to, subject, text, html }) {
  if (process.env.NODE_ENV === 'test') {
    outbox.push({ to, subject, text, html });
    return;
  }
  if (!mailConfigured()) {
    if (config.isProd) {
      // Never print the message in production: a reset link is a credential.
      throw new Error('Email is not configured (set BREVO_API_KEY and MAIL_FROM).');
    }
    console.log(`\n[dev mail] to=${to}\nsubject: ${subject}\n${text}\n`);
    return;
  }
  const res = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': config.brevoApiKey, 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      sender: { email: config.mailFrom, name: config.mailFromName },
      to: [{ email: to }],
      subject,
      textContent: text,
      htmlContent: html,
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    // Brevo's error body names the problem (bad key, unverified sender); it never contains the link.
    throw new Error(`Brevo send failed: ${res.status} ${(await res.text()).slice(0, 300)}`);
  }
}
