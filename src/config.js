const env = process.env;

const isProd = env.NODE_ENV === 'production';

export const config = {
  isProd,
  port: Number(env.PORT || 3000),
  databaseUrl: env.DATABASE_URL || 'postgres://localhost:5432/trustvault',
  // Render's managed Postgres needs TLS on its external URL; the internal one doesn't.
  databaseSsl: env.DATABASE_SSL === 'true',
  sessionTtlHours: Number(env.SESSION_TTL_HOURS || 12),
  maxUploadBytes: Number(env.MAX_UPLOAD_MB || 10) * 1024 * 1024,
  // Secure cookies need HTTPS; locally and in tests we run plain HTTP.
  secureCookies: isProd,
  // Render terminates TLS at a proxy; trust it so req.ip / req.secure are right.
  trustProxy: isProd ? 1 : false,
  // Base URL for links we email. Never built from the request's Host header, which an
  // attacker controls (host-header poisoning of reset links). Render sets RENDER_EXTERNAL_URL.
  appUrl: (env.APP_URL || env.RENDER_EXTERNAL_URL || `http://localhost:${Number(env.PORT || 3000)}`).replace(/\/+$/, ''),
  resetTtlMinutes: Number(env.RESET_TTL_MINUTES || 30),
  // Email: Brevo's HTTPS API (Render's free tier blocks outbound SMTP ports).
  brevoApiKey: env.BREVO_API_KEY || '',
  mailFrom: env.MAIL_FROM || '',
  mailFromName: env.MAIL_FROM_NAME || 'TrustVault',
};
