// Recomputes the audit hash chain from the database. Exit code 1 if tampered.
import { pool } from '../src/db.js';
import { verifyChain } from '../src/lib/audit.js';

const v = await verifyChain(pool);
console.log(JSON.stringify(v, null, 2));
await pool.end();
process.exit(v.ok ? 0 : 1);
