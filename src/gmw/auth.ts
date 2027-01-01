/**
 * The comparison protocol of exhibit 05 and the Challenge: the same circuit evaluated on
 * AUTHENTICATED shares — pairwise information-theoretic MACs on bits, as in BDOZ
 * (EUROCRYPT 2011) and TinyOT (Nielsen, Nordholt, Orlandi and Burra, CRYPTO 2012, §1):
 *
 *   The key holder has a global Δ and a local key K per bit; the MAC holder has
 *   M = K ⊕ x·Δ.  Alice holds (xA, M_A, K_A) and Bob (xB, M_B, K_B), with
 *   M_A = K_B ⊕ xA·Δ_B and M_B = K_A ⊕ xB·Δ_A.  Everything is linear under XOR.
 *
 * Inputs, AND triples and Δ come from a TRUSTED DEALER — a stand-in for TinyOT's or
 * SPDZ's offline phase, which this lab does not build. It is NOT the GMW protocol of the
 * other exhibits and is never the default.
 *
 *   Input x of P   The dealer gives an authenticated random [ρ] and tells P ρ; P
 *                  announces ε = x ⊕ ρ; [x] = [ρ] ⊕ ε.
 *   XOR            componentwise.   NOT / public constant c: Alice flips her bit by c,
 *                  Bob moves his key K_B by c·Δ_B (so Alice's MAC still verifies).
 *   AND            a dealer triple [u],[v],[w = u∧v]; open d = x ⊕ u and e = y ⊕ v WITH
 *                  MAC checks; [z] = [w] ⊕ d·[v] ⊕ e·[u] ⊕ (d∧e).
 *   Output         open each output wire WITH MAC checks — unless `checkOutput` is off,
 *                  the deliberately incomplete variant the Challenge's second exercise uses.
 *
 * Bob's deviation is the same as in protocol.ts — he XORs 1 into his share of each
 * listed wire — and he may XOR a 64-bit `tag` into the MAC of each such share, his
 * guess at Δ_A. A guess is right with probability 2^−64.
 */
import { CIRCUITS, bitOf, fromBits, plainOutput, type CircuitId } from './circuit';
import { webRandom, type RandomBytes } from '../ot/group';
import type { CheckRow } from './protocol';

const MASK = (1n << 64n) - 1n;

export interface AuthShare { readonly bit: number; readonly mac: bigint; readonly key: bigint }
interface Pair { A: AuthShare; B: AuthShare }

export interface AuthOptions {
  readonly flips?: readonly string[];
  /** 16 hex digits XORed into the MAC of every share Bob flips. */
  readonly tag?: string;
  readonly checkOutput?: boolean;
  readonly random?: RandomBytes;
}

export interface AuthResult {
  readonly circuit: CircuitId;
  readonly a: number;
  readonly b: number;
  readonly aborted: { readonly wire: string; readonly reason: string } | null;
  readonly aliceOutput: number | null;
  /** The output shares Alice sent Bob, and the ones Bob sent Alice (as sent, flips included). */
  readonly aliceOutputShares: number[] | null;
  readonly bobOutputShares: number[] | null;
  readonly bobShares: Record<string, number>;
  readonly checks: CheckRow[];
  readonly macChecks: number;
  readonly plain: number;
  readonly deltaA: string;
}

export const hex64 = (x: bigint): string => x.toString(16).padStart(16, '0');
export function parseTag(t: string | undefined): bigint {
  if (t === undefined) return 0n;
  if (typeof t !== 'string' || !/^[0-9a-f]{16}$/.test(t)) throw new TypeError('tag must be 16 lowercase hex digits');
  return BigInt(`0x${t}`);
}

export function runAuthenticated(circuitId: CircuitId, a: number, b: number, opts: AuthOptions = {}): AuthResult {
  const circuit = CIRCUITS[circuitId];
  for (const [name, v] of [['a', a], ['b', b]] as const) if (!Number.isInteger(v) || v < 0 || v > 15) throw new RangeError(`${name} must be a whole number from 0 to 15`);
  const flips = new Set(opts.flips ?? []);
  for (const w of flips) if (!circuit.gates.some((g) => g.id === w)) throw new RangeError(`no wire ${w} in this circuit`);
  const tag = parseTag(opts.tag);
  const random = opts.random ?? webRandom;
  const checkOutput = opts.checkOutput ?? true;
  const word = (): bigint => {
    const b8 = random(8);
    if (!(b8 instanceof Uint8Array) || b8.length !== 8) throw new Error('Random source returned an invalid byte string.');
    return b8.reduce((acc, x) => (acc << 8n) | BigInt(x), 0n);
  };
  const bit = (): number => random(1)[0] & 1;
  const nonzero = (): bigint => { for (;;) { const d = word(); if (d !== 0n) return d; } };
  // The dealer: each party's global key, drawn nonzero.
  const deltaA = nonzero();
  const deltaB = nonzero();
  /** The dealer authenticates a sharing xA ⊕ xB. */
  const deal = (xA: number, xB: number): Pair => {
    const KA = word(), KB = word();
    return {
      A: { bit: xA, mac: KB ^ (xA ? deltaB : 0n), key: KA },
      B: { bit: xB, mac: KA ^ (xB ? deltaA : 0n), key: KB },
    };
  };
  const xor = (p: Pair, q: Pair): Pair => ({
    A: { bit: p.A.bit ^ q.A.bit, mac: p.A.mac ^ q.A.mac, key: p.A.key ^ q.A.key },
    B: { bit: p.B.bit ^ q.B.bit, mac: p.B.mac ^ q.B.mac, key: p.B.key ^ q.B.key },
  });
  const addConst = (p: Pair, c: number): Pair => (c ? { A: { ...p.A, bit: p.A.bit ^ 1 }, B: { ...p.B, key: p.B.key ^ deltaB } } : p);
  const scale = (p: Pair, c: number): Pair => (c ? p : { A: { bit: 0, mac: 0n, key: 0n }, B: { bit: 0, mac: 0n, key: 0n } });
  const wires = new Map<string, Pair>();
  /** Bob's deviation: flip his bit (and XOR his tag into its MAC) as he obtains the wire. */
  const store = (w: string, p: Pair): void => {
    wires.set(w, flips.has(w) ? { A: p.A, B: { ...p.B, bit: p.B.bit ^ 1, mac: (p.B.mac ^ tag) & MASK } } : p);
  };
  const checks: CheckRow[] = [];
  let macChecks = 0;
  let aborted: AuthResult['aborted'] = null;
  /** Both open their share of w; each checks the other's MAC. Alice aborts on a bad MAC from Bob. */
  const open = (w: string, p: Pair, checked: boolean): number => {
    // Bob checks Alice's MAC too; an honest Alice always passes.
    if (p.A.mac !== (p.B.key ^ (p.A.bit ? deltaB : 0n))) throw new Error('an honest share failed its MAC');
    if (checked) {
      macChecks++;
      if (p.B.mac !== (p.A.key ^ (p.B.bit ? deltaA : 0n))) {
        aborted = { wire: w, reason: `Bob’s share of ${w} failed its MAC check (M ≠ K ⊕ x·Δ)` };
        checks.push({ key: 'mac', ok: false, enforced: true, text: aborted.reason });
        throw new AbortSignal();
      }
    }
    return p.A.bit ^ p.B.bit;
  };

  let aliceOutputShares: number[] | null = null;
  let bobOutputShares: number[] | null = null;
  let aliceOutput: number | null = null;
  try {
    for (const gate of circuit.gates) {
      const [p, q] = gate.in.map((w) => wires.get(w)!);
      switch (gate.op) {
        case 'IN': {
          const rA = bit(), rB = bit();
          const rho = deal(rA, rB);
          const x = bitOf(gate.owner === 'A' ? a : b, gate.bit!);
          const eps = x ^ rA ^ rB; // announced by the owner, who knows ρ
          store(gate.id, addConst(rho, eps));
          break;
        }
        case 'XOR': store(gate.id, xor(p, q)); break;
        case 'NOT': store(gate.id, addConst(p, 1)); break;
        case 'AND': {
          const uA = bit(), uB = bit(), vA = bit(), vB = bit(), wA = bit();
          const u = deal(uA, uB), v = deal(vA, vB);
          const w = deal(wA, ((uA ^ uB) & (vA ^ vB)) ^ wA);
          const d = open(`${gate.id} (d)`, xor(p, u), true);
          const e = open(`${gate.id} (e)`, xor(q, v), true);
          store(gate.id, addConst(xor(xor(w, scale(v, d)), scale(u, e)), d & e));
          break;
        }
      }
    }
    const out = circuit.outputs.map((w) => open(w, wires.get(w)!, checkOutput));
    aliceOutputShares = circuit.outputs.map((w) => wires.get(w)!.A.bit);
    bobOutputShares = circuit.outputs.map((w) => wires.get(w)!.B.bit);
    aliceOutput = fromBits(out);
    checks.push({ key: 'mac', ok: true, enforced: true, text: `Every share Bob opened carried a valid MAC (${macChecks} checks)` });
  } catch (e) {
    if (!(e instanceof AbortSignal)) throw e;
    const partial = circuit.outputs.every((w) => wires.has(w));
    if (partial) aliceOutputShares = circuit.outputs.map((w) => wires.get(w)!.A.bit);
  }
  const bobShares: Record<string, number> = {};
  for (const [w, p] of wires) bobShares[w] = p.B.bit;
  return { circuit: circuitId, a, b, aborted, aliceOutput, aliceOutputShares, bobOutputShares, bobShares, checks, macChecks, plain: plainOutput(circuit, a, b), deltaA: hex64(deltaA) };
}

class AbortSignal extends Error {}
