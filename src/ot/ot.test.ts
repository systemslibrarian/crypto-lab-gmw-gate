import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { ORDER, Point, PointError, decodePoint, encode, fromHex, mul, mulBase, randomScalar, sha256, toHex, webRandom } from './group';
import { OT_LABEL, otKey, padBit, receiverChoose, receiverKey, sameR, senderKeys, senderSetup } from './chouOrlandi';
import { seededBytes } from '../testing/seeded';

const rfc = JSON.parse(readFileSync(resolve('src/ot/rfc9496-vectors.json'), 'utf8')) as { multiples: string[]; invalid: { why: string; hex: string }[] };

describe('ristretto255 (RFC 9496 Appendix A)', () => {
  it('A.1: the encodings of 0·B to 15·B, by scalar multiplication and by repeated addition', () => {
    expect(rfc.multiples).toHaveLength(16);
    let acc = Point.ZERO;
    rfc.multiples.forEach((hex, i) => {
      expect(toHex(encode(mulBase(BigInt(i)))), `${i}·B`).toBe(hex);
      expect(toHex(encode(acc)), `sum of ${i} B`).toBe(hex);
      acc = acc.add(Point.BASE);
    });
    // The group order: ℓ·B is the identity.
    expect(ORDER).toBe(2n ** 252n + 27742317777372353535851937790883648493n);
    expect(mul(Point.BASE, ORDER).is0()).toBe(true);
  });

  it('FAIL-CLOSED A.2: every one of the 29 invalid encodings is rejected, as is the identity and a wrong length', () => {
    expect(rfc.invalid).toHaveLength(29);
    for (const { hex, why } of rfc.invalid) expect(() => decodePoint(fromHex(hex)), why).toThrow(PointError);
    expect(() => decodePoint(fromHex(rfc.multiples[0]))).toThrow('the identity element');
    expect(() => decodePoint(new Uint8Array(31))).toThrow('32 bytes');
    for (const hex of rfc.multiples.slice(1)) expect(toHex(encode(decodePoint(fromHex(hex))))).toBe(hex);
  });
});

describe('SHA-256 (FIPS 180-4)', () => {
  it('the FIPS 180-2 two-block and one-million-a vectors, and agreement with node:crypto', () => {
    const te = new TextEncoder();
    expect(toHex(sha256(te.encode('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')))).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
    expect(toHex(sha256(te.encode('a'.repeat(1_000_000))))).toBe('cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');
    const rnd = seededBytes(7);
    for (const n of [0, 1, 55, 56, 64, 65, 200]) {
      const m = rnd(n);
      expect(toHex(sha256(m))).toBe(createHash('sha256').update(m).digest('hex'));
    }
  });
});

describe('Chou–Orlandi OT (LATINCRYPT 2015, §2.1)', () => {
  it('the key hash is SHA-256 over the stated encoding (rebuilt here with node:crypto)', () => {
    const rnd = seededBytes(3);
    const [S, R, P] = [rnd(32), rnd(32), rnd(32)];
    const want = createHash('sha256').update(Buffer.concat([Buffer.from(OT_LABEL, 'ascii'), Buffer.from([0, 9, 0x01, 0x02]), S, R, P])).digest('hex');
    expect(toHex(otKey(9, 0x0102, S, R, P))).toBe(want);
    expect(OT_LABEL).toHaveLength(25);
  });

  it('1-out-of-4 and 1-out-of-2: the receiver’s key is k_c and no other; y(R − cS) = xS', () => {
    for (const n of [2, 4]) {
      const rnd = seededBytes(11 + n);
      const setup = senderSetup(rnd);
      for (let c = 0; c < n; c++) {
        const x = randomScalar(rnd);
        const { R } = receiverChoose(setup.S, c, n, x);
        // Independent of the OT code: R is cS + xB, so y(R − cS) is xyB = xS.
        const Sp = decodePoint(setup.S);
        expect(toHex(encode(mul(decodePoint(R).subtract(mul(Sp, BigInt(c))), setup.y)))).toBe(toHex(encode(mul(Sp, x))));
        const { keys } = senderKeys(setup, R, n, 1, c);
        const kR = toHex(receiverKey(x, setup.S, R, 1, c));
        keys.forEach((k, j) => expect(toHex(k) === kR, `n=${n} c=${c} j=${j}`).toBe(j === c));
      }
    }
  });

  it('Lemma 1, computed: for every other choice c′ there is an x′ giving the same R', () => {
    const rnd = seededBytes(21);
    const setup = senderSetup(rnd);
    for (let c = 0; c < 4; c++) {
      const x = randomScalar(rnd);
      const { R } = receiverChoose(setup.S, c, 4, x);
      for (let c2 = 0; c2 < 4; c2++) expect(toHex(receiverChoose(setup.S, c2, 4, sameR(x, setup.y, c, c2)).R)).toBe(toHex(R));
    }
  });

  it('the pad is the low bit of the key’s first byte', () => {
    expect(padBit(Uint8Array.from([0xfe, 1]))).toBe(0);
    expect(padBit(Uint8Array.from([0x01, 0]))).toBe(1);
  });

  it('FAIL-CLOSED: a choice outside [n], n below 2, an identity or malformed S or R, a bad random source', () => {
    const rnd = seededBytes(5);
    const setup = senderSetup(rnd);
    for (const c of [-1, 4, 1.5]) expect(() => receiverChoose(setup.S, c, 4, 5n)).toThrow('the choice must be');
    expect(() => receiverChoose(setup.S, 0, 1, 5n)).toThrow('n must be at least 2');
    expect(() => receiverChoose(new Uint8Array(32), 0, 2, 5n)).toThrow('the identity element');
    expect(() => senderKeys(setup, new Uint8Array(32), 4, 1, 0)).toThrow('the identity element');
    expect(() => senderKeys(setup, fromHex(rfc.invalid[0].hex), 4, 1, 0)).toThrow('not a canonical');
    expect(() => randomScalar(() => new Uint8Array(3))).toThrow('invalid byte string');
    expect(() => otKey(256, 0, setup.S, setup.S, setup.S)).toThrow('one byte');
  });

  it('a zero scalar draw is redrawn; scalars are 64 little-endian bytes mod ℓ', () => {
    let calls = 0;
    const k = randomScalar(() => { calls++; const b = new Uint8Array(64); if (calls > 1) b[0] = 7; return b; });
    expect(calls).toBe(2);
    expect(k).toBe(7n);
    const b = new Uint8Array(64); b[32] = 1;
    expect(randomScalar(() => b)).toBe((1n << 256n) % ORDER);
  });

  it('the page’s randomness is crypto.getRandomValues', () => {
    const spy = vi.spyOn(crypto, 'getRandomValues');
    expect(webRandom(16)).toHaveLength(16);
    expect(spy).toHaveBeenCalled();
    spy.mockRestore();
  });
});
