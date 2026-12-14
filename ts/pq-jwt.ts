/**
 * Post-Quantum JWT (TypeScript)
 * ลายเซ็น: ML-DSA-65 (FIPS 204, เดิมชื่อ CRYSTALS-Dilithium3)
 * header.alg = "ML-DSA-65" ตาม draft-ietf-cose-dilithium (JOSE)
 *
 * ติดตั้ง:  npm i @noble/post-quantum
 * รัน:      npx tsx pq-jwt.ts
 */
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { randomBytes } from 'node:crypto';

const ALG = 'ML-DSA-65';
const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- base64url ----------
const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
const fromB64u = (s: string): Uint8Array => {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new JwtError('invalid base64url');
  return new Uint8Array(Buffer.from(s, 'base64url'));
};

export class JwtError extends Error {}

export interface JwtClaims {
  iss?: string; sub?: string; aud?: string | string[];
  exp?: number; nbf?: number; iat?: number; jti?: string;
  [k: string]: unknown;
}

export interface KeyPair { publicKey: Uint8Array; secretKey: Uint8Array }

// ---------- keys ----------
export function generateKeyPair(): KeyPair {
  // seed 32 ไบต์จาก CSPRNG ของระบบ
  return ml_dsa65.keygen(new Uint8Array(randomBytes(32)));
}

// ---------- sign ----------
export function sign(
  claims: JwtClaims,
  secretKey: Uint8Array,
  opts: { expiresInSec?: number; kid?: string } = {},
): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: JwtClaims = { iat: now, jti: b64u(randomBytes(16)), ...claims };
  if (opts.expiresInSec !== undefined) payload.exp = now + opts.expiresInSec;

  const header: Record<string, string> = { alg: ALG, typ: 'JWT' };
  if (opts.kid) header.kid = opts.kid;

  const signingInput = `${b64u(enc.encode(JSON.stringify(header)))}.${b64u(enc.encode(JSON.stringify(payload)))}`;
  const sig = ml_dsa65.sign(enc.encode(signingInput), secretKey);
  return `${signingInput}.${b64u(sig)}`;
}

// ---------- verify ----------
export function verify(
  token: string,
  publicKey: Uint8Array,
  opts: { issuer?: string; audience?: string; leewaySec?: number } = {},
): JwtClaims {
  const parts = token.split('.');
  if (parts.length !== 3) throw new JwtError('malformed token');
  const [h, p, s] = parts;

  let header: any;
  try { header = JSON.parse(dec.decode(fromB64u(h))); } catch { throw new JwtError('bad header'); }
  // ล็อก alg ไว้ตายตัว — กันการโจมตีแบบ alg confusion / "none"
  if (header?.alg !== ALG) throw new JwtError(`unexpected alg: ${header?.alg}`);

  const sig = fromB64u(s);
  if (!ml_dsa65.verify(sig, enc.encode(`${h}.${p}`), publicKey)) {
    throw new JwtError('invalid signature');
  }

  let claims: JwtClaims;
  try { claims = JSON.parse(dec.decode(fromB64u(p))); } catch { throw new JwtError('bad payload'); }

  const now = Math.floor(Date.now() / 1000);
  const leeway = opts.leewaySec ?? 30;
  if (typeof claims.exp === 'number' && now > claims.exp + leeway) throw new JwtError('token expired');
  if (typeof claims.nbf === 'number' && now + leeway < claims.nbf) throw new JwtError('token not yet valid');
  if (opts.issuer !== undefined && claims.iss !== opts.issuer) throw new JwtError('bad issuer');
  if (opts.audience !== undefined) {
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(opts.audience)) throw new JwtError('bad audience');
  }
  return claims;
}

// ---------- demo ----------
if (import.meta.url === `file://${process.argv[1]}`) {
  const { publicKey, secretKey } = generateKeyPair();
  console.log(`public key: ${publicKey.length} B, secret key: ${secretKey.length} B`);

  const token = sign({ sub: 'user-123', iss: 'auth.example.com', aud: 'api', role: 'admin' },
    secretKey, { expiresInSec: 3600, kid: 'pq-key-1' });
  console.log(`token length: ${token.length} chars`);
  console.log('verified:', verify(token, publicKey, { issuer: 'auth.example.com', audience: 'api' }));

  // แก้ payload → ต้องไม่ผ่าน
  const [h, , s] = token.split('.');
  const forged = `${h}.${b64u(enc.encode(JSON.stringify({ sub: 'user-123', role: 'superadmin' })))}.${s}`;
  try { verify(forged, publicKey); console.log('❌ forged accepted'); }
  catch (e) { console.log('✅ forged rejected:', (e as Error).message); }
}
