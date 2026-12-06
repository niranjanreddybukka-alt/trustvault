// Password hashing with Node's built-in scrypt (memory-hard, no native addon to break on deploy).
import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(crypto.scrypt);
const KEYLEN = 64;
const PARAMS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, KEYLEN, PARAMS);
  return `scrypt$${salt.toString('base64')}$${key.toString('base64')}`;
}

export async function verifyPassword(password, stored) {
  const [scheme, saltB64, keyB64] = String(stored).split('$');
  if (scheme !== 'scrypt' || !saltB64 || !keyB64) return false;
  const expected = Buffer.from(keyB64, 'base64');
  const actual = await scrypt(password, Buffer.from(saltB64, 'base64'), expected.length, PARAMS);
  return crypto.timingSafeEqual(actual, expected);
}

// Used when the email doesn't exist, so "no such user" and "wrong password"
// take the same time and can't be told apart by timing.
const DUMMY_HASH = await hashPassword(crypto.randomBytes(16).toString('hex'));
export async function burnPasswordCheck(password) {
  await verifyPassword(password, DUMMY_HASH);
  return false;
}
