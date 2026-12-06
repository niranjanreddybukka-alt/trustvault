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
};
