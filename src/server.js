import { createApp } from './app.js';
import { config } from './config.js';
import { promoteToAdmin } from './lib/admin.js';

// Optional: promote an EXISTING account to admin at startup (sign up first, then set the env var).
// Never applied at signup, so nobody can register that email first and become admin.
async function bootstrapAdmin() {
  const email = (process.env.BOOTSTRAP_ADMIN_EMAIL || '').trim().toLowerCase();
  if (!email) return;
  if (await promoteToAdmin(email, 'BOOTSTRAP_ADMIN_EMAIL')) console.log(`promoted ${email} to admin`);
}

await bootstrapAdmin();
createApp().listen(config.port, () => {
  console.log(`TrustVault listening on :${config.port}`);
});
