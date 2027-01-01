/**
 * ristretto255 (RFC 9496) and SHA-256 (FIPS 180-4), both from Paul Miller's @noble
 * libraries: @noble/curves for the group, @noble/hashes for the hash. Chosen over
 * WebCrypto because WebCrypto has neither ristretto255 nor a synchronous hash, and the
 * protocol here runs gate by gate in ordinary synchronous code.
 *
 * ristretto255 is a prime-order group built on Curve25519, so every decoded element is
 * in the group and no cofactor clearing is needed — which is what Chou and Orlandi's
 * "verify P ∈ G" step asks for (their §2 and §3). src/ot/ot.test.ts pins RFC 9496
 * Appendix A.1 (the sixteen multiples of the generator) and A.2 (every invalid encoding
 * must be rejected).
 *
 * Not constant-time: the choice-dependent multiples below are indexed by a secret. This
 * is a teaching demo; see the README.
 */
import { ristretto255 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';

export const Point = ristretto255.Point;
export type Pt = InstanceType<typeof Point>;
/** ℓ, the order of ristretto255 (RFC 9496 §4.1). */
export const ORDER: bigint = Point.Fn.ORDER;

export type RandomBytes = (n: number) => Uint8Array;
/** The only randomness the page uses. A unit test pins it. */
export const webRandom: RandomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

export const toHex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export function fromHex(h: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(h)) throw new TypeError('not lowercase hexadecimal');
  return Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
}

export const mod = (k: bigint): bigint => ((k % ORDER) + ORDER) % ORDER;

/** A scalar from 64 random bytes read little-endian, reduced mod ℓ; redrawn if zero. */
export function randomScalar(random: RandomBytes): bigint {
  for (;;) {
    const b = random(64);
    if (!(b instanceof Uint8Array) || b.length !== 64) throw new Error('Random source returned an invalid byte string.');
    let k = 0n;
    for (let i = 63; i >= 0; i--) k = (k << 8n) | BigInt(b[i]);
    k = mod(k);
    if (k !== 0n) return k;
  }
}

/** k·P for any k; k ≡ 0 gives the identity (noble refuses a zero scalar). */
export function mul(p: Pt, k: bigint): Pt {
  const s = mod(k);
  return s === 0n ? Point.ZERO : p.multiply(s);
}
export const mulBase = (k: bigint): Pt => mul(Point.BASE, k);

export class PointError extends Error {}

/**
 * RFC 9496 §4.3.1 Decode, then refuse the identity. Throws a PointError naming the
 * failed check; a caller that receives a point from the other party aborts on it.
 */
export function decodePoint(bytes: Uint8Array): Pt {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) throw new PointError('a ristretto255 encoding is 32 bytes');
  let p: Pt;
  try {
    p = Point.fromBytes(bytes);
  } catch {
    throw new PointError('not a canonical ristretto255 encoding');
  }
  if (p.is0()) throw new PointError('the identity element');
  return p;
}

export const encode = (p: Pt): Uint8Array => p.toBytes();

export { sha256 };
