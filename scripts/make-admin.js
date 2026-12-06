// Usage: npm run make-admin -- someone@example.com
import { pool } from '../src/db.js';
import { promoteToAdmin } from '../src/lib/admin.js';

const email = process.argv[2];
if (!email) {
  console.error('usage: npm run make-admin -- <email>');
  process.exit(1);
}
const changed = await promoteToAdmin(email, 'make-admin script');
console.log(changed ? `${email} is now an admin` : `no change (no such user, or already admin)`);
await pool.end();
