/**
 * The Chou–Orlandi "simplest" random OT (LATINCRYPT 2015, §2.1), 1-out-of-n, on
 * ristretto255:
 *
 *   Setup (once per sender and session)   S = y·B,  T = y·S        sender → receiver: S
 *   Choose (per OT, choice c ∈ [n])       R = c·S + x·B            receiver → sender: R
 *   Key derivation                        k_j = H(S, R, y·R − j·T)  for every j ∈ [n]  (sender)
 *                                         k_R = H(S, R, x·S)        (receiver; = k_c)
 *
 * since y·R − j·T = x·y·B + (c − j)·T. The sender then sends each message masked by its
 * key. Here every message is ONE BIT and the mask is the low bit of the key's first byte
 * (a one-time pad; the paper's §2.2 uses a symmetric cipher — simplified, and the page
 * says so). Lemma 1 of the paper: R is a uniform group element whatever c is, so even an
 * unbounded sender learns nothing about the choice. `sameR` below computes that.
 *
 * EXACT ENCODING of H (SHA-256):
 *   ASCII "crypto-lab-gmw-gate/OT/v1"   25 bytes, the domain label
 *   0x00                                 1 byte, ends the label
 *   session                              1 byte (0x01 AND-gate OTs, 0x02 and 0x03 the two triple directions)
 *   index                                2 bytes, big-endian: which OT of the session
 *   S ‖ R ‖ P                            32 bytes each, RFC 9496 encodings
 *
 * The proceedings version's UC-security claim was withdrawn by the authors (revised
 * paper, §1.1; see Genç, Iovino and Rial, IPL 2020). This lab uses the OT only inside
 * semi-honest GMW.
 */
import { decodePoint, encode, mod, mul, mulBase, randomScalar, sha256, type Pt, type RandomBytes } from './group';

export const OT_LABEL = 'crypto-lab-gmw-gate/OT/v1';
export const SESSION = { and: 1, tripleAliceSends: 2, tripleBobSends: 3 } as const;

export function otKey(session: number, index: number, S: Uint8Array, R: Uint8Array, P: Uint8Array): Uint8Array {
  if (!Number.isInteger(session) || session < 0 || session > 255) throw new RangeError('session is one byte');
  if (!Number.isInteger(index) || index < 0 || index > 0xffff) throw new RangeError('index is two bytes');
  const label = new TextEncoder().encode(OT_LABEL);
  const buf = new Uint8Array(label.length + 1 + 1 + 2 + 96);
  buf.set(label, 0);
  let o = label.length;
  buf[o++] = 0;
  buf[o++] = session;
  buf[o++] = index >> 8;
  buf[o++] = index & 0xff;
  buf.set(S, o);
  buf.set(R, o + 32);
  buf.set(P, o + 64);
  return sha256(buf);
}

/** The one-bit pad taken from a key. */
export const padBit = (key: Uint8Array): number => key[0] & 1;

export interface SenderSetup {
  readonly y: bigint;
  readonly S: Uint8Array;
  readonly T: Pt;
}

export function senderSetup(random: RandomBytes): SenderSetup {
  const y = randomScalar(random);
  const S = mulBase(y);
  return { y, S: encode(S), T: mul(S, y) };
}

export interface Choice {
  readonly x: bigint;
  readonly R: Uint8Array;
}

/** The receiver's message for choice c ∈ [n]. Refuses an S that is not a non-identity group element. */
export function receiverChoose(S: Uint8Array, c: number, n: number, x: bigint): Choice {
  if (!Number.isInteger(n) || n < 2) throw new RangeError('n must be at least 2');
  if (!Number.isInteger(c) || c < 0 || c >= n) throw new RangeError(`the choice must be a whole number from 0 to ${n - 1}`);
  const Sp = decodePoint(S);
  return { x, R: encode(mul(Sp, BigInt(c)).add(mulBase(x))) };
}

/** The sender's n keys, and the n points they hash, for one received R. Refuses a bad R. */
export function senderKeys(setup: SenderSetup, R: Uint8Array, n: number, session: number, index: number): { keys: Uint8Array[]; points: Uint8Array[] } {
  const Rp = decodePoint(R);
  const yR = mul(Rp, setup.y);
  const keys: Uint8Array[] = [];
  const points: Uint8Array[] = [];
  for (let j = 0; j < n; j++) {
    const P = encode(yR.subtract(mul(setup.T, BigInt(j))));
    points.push(P);
    keys.push(otKey(session, index, setup.S, R, P));
  }
  return { keys, points };
}

/** The receiver's one key. */
export function receiverKey(x: bigint, S: Uint8Array, R: Uint8Array, session: number, index: number): Uint8Array {
  return otKey(session, index, S, R, encode(mul(decodePoint(S), x)));
}

/**
 * Lemma 1, computed: for another choice c′ the scalar x′ = x + (c − c′)·y gives the
 * same R. (Only someone who knows y can find it — the lab, not the receiver — which is
 * exactly why the same R fits every choice.)
 */
export function sameR(x: bigint, y: bigint, c: number, cPrime: number): bigint {
  return mod(x + BigInt(c - cPrime) * y);
}
