/**
 * Two-party GMW over a Boolean circuit (Goldreich, Micali and Wigderson, STOC 1987; the
 * protocol for passive — semi-honest — parties), run between two separate state
 * machines, Alice and Bob, that see only their own state and the messages delivered to
 * them.
 *
 *   Inputs    The owner of input bit x draws r, sends r to the other party and keeps x ⊕ r.
 *   XOR       Each party XORs its own shares. NOT: Alice flips her share, Bob does nothing.
 *   AND       mode 'ot': Alice draws s, offers T[i,j] = s ⊕ ((xA ⊕ i) ∧ (yA ⊕ j)); Bob takes
 *             T[xB, yB] by a real 1-out-of-4 Chou–Orlandi OT (src/ot/chouOrlandi.ts).
 *             mode 'beaver': a triple u, v, w = u ∧ v made OFFLINE from two 1-out-of-2
 *             Chou–Orlandi OTs (one per cross term); online both open d = x ⊕ u, e = y ⊕ v
 *             and z = w ⊕ (d ∧ v) ⊕ (e ∧ u) ⊕ (d ∧ e), the public term added by Alice.
 *   Outputs   Each party sends its output shares; both XOR.
 *
 * FLOWS. Every message carries the flow it can be sent in: one more than the latest
 * flow of anything the sender used to compute it. So messages that do not depend on
 * each other share a flow, and the number of flows is the protocol's round count when
 * a round means one simultaneous exchange (not a round trip) — counted from this
 * transcript, never from a formula.
 *
 * DEVIATION. `flips` makes Bob malicious: after he obtains his share of a listed wire he
 * XORs 1 into it and uses the flipped share from then on (in later gates, OT choices,
 * openings and the output he sends). Alice stays honest and runs every check below.
 */
import { CIRCUITS, andCount, andLayers, bitOf, evaluatePlain, fromBits, plainOutput, type Circuit, type CircuitId, type Gate, type PartyId } from './circuit';
import { receiverChoose, receiverKey, senderKeys, senderSetup, padBit, SESSION, type SenderSetup } from '../ot/chouOrlandi';
import { PointError, decodePoint, randomScalar, sha256, toHex, webRandom, type RandomBytes } from '../ot/group';

export type Mode = 'ot' | 'beaver';
export type Phase = 'offline' | 'online';
export type MsgKind = 'circuit-hash' | 'input-share' | 'ot-setup' | 'ot-choose' | 'ot-table' | 'open' | 'output-share';

export interface Msg {
  readonly phase: Phase;
  readonly flow: number;
  readonly from: PartyId;
  readonly to: PartyId;
  readonly kind: MsgKind;
  readonly gate?: string;
  /** Hex for points and hashes; a string of 0/1 for bits. */
  readonly data: string;
}

export interface CheckRow { readonly key: string; readonly ok: boolean; readonly enforced: boolean; readonly text: string }

/** Where a party's random coins come from. Labels name each draw; ctx is what the party knows at the time. */
export interface Coins {
  bit(label: string, ctx?: CoinCtx): number;
  scalar(label: string, ctx?: CoinCtx): bigint;
}
export interface CoinCtx { readonly choice?: number; readonly xA?: number; readonly yA?: number }

export function freshCoins(random: RandomBytes = webRandom): Coins {
  return {
    bit: () => {
      const b = random(1);
      if (!(b instanceof Uint8Array) || b.length !== 1) throw new Error('Random source returned an invalid byte string.');
      return b[0] & 1;
    },
    scalar: () => randomScalar(random),
  };
}

/** Wraps coins and keeps every draw by label, so a run can be replayed or re-solved. */
export function recording(inner: Coins): Coins & { bits: Map<string, number>; scalars: Map<string, bigint> } {
  const bits = new Map<string, number>();
  const scalars = new Map<string, bigint>();
  return {
    bits,
    scalars,
    bit: (label, ctx) => { const v = inner.bit(label, ctx); bits.set(label, v); return v; },
    scalar: (label, ctx) => { const v = inner.scalar(label, ctx); scalars.set(label, v); return v; },
  };
}

export interface OtRecord {
  readonly gate: string;
  readonly index: number;
  readonly choice: number;
  readonly x: string;
  readonly R: string;
  readonly table: number[];
  readonly keys: string[];
  readonly points: string[];
  readonly pads: number[];
  readonly ciphertexts: number[];
  readonly receiverKey: string;
  readonly aliceShare: number;
  readonly bobShare: number;
}

export interface TripleRecord {
  readonly gate: string;
  readonly uA: number; readonly vA: number; readonly wA: number;
  readonly uB: number; readonly vB: number; readonly wB: number;
  readonly d: number; readonly e: number;
}

export interface WireRow {
  readonly id: string;
  readonly op: Gate['op'];
  readonly in: readonly string[];
  readonly layer: number;
  readonly alice: number | null;
  readonly bob: number | null;
  readonly plain: number;
}

export class Abort extends Error {
  constructor(readonly by: PartyId, readonly check: string, message: string) { super(message); }
}

export interface RunOptions {
  readonly mode?: Mode;
  readonly coinsA?: Coins;
  readonly coinsB?: Coins;
  readonly flips?: readonly string[];
}

export interface RunResult {
  readonly circuit: CircuitId;
  readonly mode: Mode;
  readonly a: number;
  readonly b: number;
  readonly messages: Msg[];
  readonly wires: WireRow[];
  readonly ots: OtRecord[];
  readonly triples: TripleRecord[];
  readonly setup: { readonly S: string; readonly y: string } | null;
  readonly checks: CheckRow[];
  readonly aborted: { readonly by: PartyId; readonly check: string; readonly reason: string } | null;
  readonly aliceOutput: number | null;
  readonly bobOutput: number | null;
  readonly plain: number;
  readonly onlineFlows: number;
  readonly offlineFlows: number;
  readonly otCount: { readonly offline: number; readonly online: number; readonly n: 2 | 4 };
  readonly flips: readonly string[];
}

/** SHA-256 of the circuit's gate list, as each party computes it from its own copy. */
export function circuitHash(c: Circuit): string {
  const canon = c.gates.map((g) => `${g.id}=${g.op}(${g.in.join(',')})${g.owner ? `:${g.owner}${g.bit}` : ''}`).join(';') + `|out:${c.outputs.join(',')}`;
  return toHex(sha256(new TextEncoder().encode(canon)));
}

class Party {
  readonly share = new Map<string, number>();
  readonly ready = new Map<string, number>();
  constructor(readonly id: PartyId, readonly input: number, readonly coins: Coins, readonly flips: ReadonlySet<string>) {}
  set(w: string, v: number, ready: number): void {
    // [extension] point: with n parties each wire has n shares and each AND gate runs a pairwise OT for every ordered pair.
    this.share.set(w, this.flips.has(w) ? v ^ 1 : v);
    this.ready.set(w, ready);
  }
  get(w: string): number { return this.share.get(w)!; }
  at(w: string): number { return this.ready.get(w)!; }
}

const isBit = (s: string, n = 1): boolean => new RegExp(`^[01]{${n}}$`).test(s);

export function runGmw(circuitId: CircuitId, a: number, b: number, opts: RunOptions = {}): RunResult {
  const circuit = CIRCUITS[circuitId];
  if (!circuit) throw new TypeError('Unknown circuit.');
  for (const [name, v] of [['a', a], ['b', b]] as const) if (!Number.isInteger(v) || v < 0 || v > 15) throw new RangeError(`${name} must be a whole number from 0 to 15`);
  const mode = opts.mode ?? 'ot';
  const flips = new Set(opts.flips ?? []);
  for (const w of flips) if (!circuit.gates.some((g) => g.id === w)) throw new RangeError(`no wire ${w} in this circuit`);
  const A = new Party('A', a, opts.coinsA ?? freshCoins(), new Set());
  const B = new Party('B', b, opts.coinsB ?? freshCoins(), flips);
  const messages: Msg[] = [];
  const ots: OtRecord[] = [];
  const triples: TripleRecord[] = [];
  const checks: CheckRow[] = [];
  const counts = { inputShares: 0, rPoints: 0, otGates: new Set<string>(), opens: new Set<string>(), outputShares: 0 };
  const ands = circuit.gates.filter((g) => g.op === 'AND');
  const andIndex = new Map(ands.map((g, i) => [g.id, i]));

  const send = (phase: Phase, from: PartyId, kind: MsgKind, deps: number[], data: string, gate?: string): Msg => {
    const m: Msg = { phase, flow: Math.max(0, ...deps) + 1, from, to: from === 'A' ? 'B' : 'A', kind, data, ...(gate ? { gate } : {}) };
    messages.push(m);
    return m;
  };
  /** Alice's checks on what she receives. A failed check aborts the run. */
  const aliceCheck = (key: string, ok: boolean, text: string): void => {
    if (!ok) {
      checks.push({ key, ok: false, enforced: true, text });
      throw new Abort('A', key, text);
    }
  };
  const bobCheck = (ok: boolean, key: string, text: string): void => {
    if (!ok) throw new Abort('B', key, text);
  };
  const decodeFor = (who: PartyId, key: string, hex: string): void => {
    try {
      decodePoint(Uint8Array.from(hex.match(/../g)!.map((x) => parseInt(x, 16))));
    } catch (e) {
      const why = e instanceof PointError ? e.message : 'not a point';
      if (who === 'A') aliceCheck(key, false, `an OT point Bob sent is ${why}`);
      else bobCheck(false, key, `an OT point Alice sent is ${why}`);
    }
  };

  let setup: SenderSetup | null = null;
  let offlineFlows = 0;
  let otOffline = 0;
  let otOnline = 0;
  let aborted: RunResult['aborted'] = null;
  const tripleState = new Map<string, { uA: number; vA: number; wA: number; uB: number; vB: number; wB: number }>();

  try {
    // ── Offline (Beaver mode only): one triple per AND gate, from two 1-out-of-2 OTs ──
    if (mode === 'beaver' && ands.length > 0) {
      const sA = senderSetup(scalarBytes(A.coins.scalar('ot-y2')));
      const sB = senderSetup(scalarBytes(B.coins.scalar('ot-y3')));
      const mA = send('offline', 'A', 'ot-setup', [], toHex(sA.S), 'session 2');
      const mB = send('offline', 'B', 'ot-setup', [], toHex(sB.S), 'session 3');
      decodeFor('B', 'triple-setup', mA.data);
      decodeFor('A', 'triple-ot-points', mB.data);
      for (const [k, g] of ands.entries()) {
        const uA = A.coins.bit(`tri-u:${g.id}`), vA = A.coins.bit(`tri-v:${g.id}`), r1 = A.coins.bit(`tri-r:${g.id}`);
        const uB = B.coins.bit(`tri-u:${g.id}`), vB = B.coins.bit(`tri-v:${g.id}`), r2 = B.coins.bit(`tri-r:${g.id}`);
        // OT 1: Alice sends (r1, r1 ⊕ uA); Bob chooses vB and learns r1 ⊕ uA·vB.
        const xB = B.coins.scalar(`tri-x:${g.id}`, { choice: vB });
        const c1 = receiverChoose(sA.S, vB, 2, xB);
        const m1 = send('offline', 'B', 'ot-choose', [mA.flow], toHex(c1.R), g.id);
        decodeFor('A', 'triple-ot-points', m1.data);
        const k1 = senderKeys(sA, c1.R, 2, SESSION.tripleAliceSends, k).keys;
        const e1 = [r1, r1 ^ uA].map((v, j) => v ^ padBit(k1[j]));
        const t1 = send('offline', 'A', 'ot-table', [m1.flow], e1.join(''), g.id);
        bobCheck(isBit(t1.data, 2), 'triple-ot-table', 'a triple OT table from Alice is not two bits');
        const got1 = e1[vB] ^ padBit(receiverKey(xB, sA.S, c1.R, SESSION.tripleAliceSends, k));
        // OT 2: Bob sends (r2, r2 ⊕ uB); Alice chooses vA and learns r2 ⊕ uB·vA.
        const xA = A.coins.scalar(`tri-x:${g.id}`, { choice: vA });
        const c2 = receiverChoose(sB.S, vA, 2, xA);
        const m2 = send('offline', 'A', 'ot-choose', [mB.flow], toHex(c2.R), g.id);
        decodeFor('B', 'triple-setup', m2.data);
        const k2 = senderKeys(sB, c2.R, 2, SESSION.tripleBobSends, k).keys;
        const e2 = [r2, r2 ^ uB].map((v, j) => v ^ padBit(k2[j]));
        const t2 = send('offline', 'B', 'ot-table', [m2.flow], e2.join(''), g.id);
        aliceCheck('triple-ot-table', isBit(t2.data, 2), 'a triple OT table from Bob is not two bits');
        const got2 = e2[vA] ^ padBit(receiverKey(xA, sB.S, c2.R, SESSION.tripleBobSends, k));
        tripleState.set(g.id, { uA, vA, wA: (uA & vA) ^ r1 ^ got2, uB, vB, wB: (uB & vB) ^ got1 ^ r2 });
        otOffline += 2;
        offlineFlows = Math.max(offlineFlows, t1.flow, t2.flow);
      }
      checks.push({ key: 'triple-ot-points', ok: true, enforced: true, text: `Every OT point Bob sent while making the ${ands.length} triples decodes as a ristretto255 element and is not the identity` });
      checks.push({ key: 'triple-ot-table', ok: true, enforced: true, text: 'Every triple OT table Bob sent is exactly two bits' });
    }

    // ── Online ──
    const hashMsg = send('online', 'B', 'circuit-hash', [], circuitHash(circuit));
    aliceCheck('circuit', hashMsg.data === circuitHash(circuit), 'Bob’s circuit hash differs from Alice’s: they are not running the same circuit');
    checks.push({ key: 'circuit', ok: true, enforced: true, text: 'Bob’s SHA-256 of the gate list equals Alice’s: both run the same circuit' });

    let setupMsg: Msg | null = null;
    if (mode === 'ot' && ands.length > 0) {
      setup = senderSetup(scalarBytes(A.coins.scalar('ot-y')));
      setupMsg = send('online', 'A', 'ot-setup', [], toHex(setup.S), 'session 1');
      decodeFor('B', 'ot-setup', setupMsg.data);
    }

    for (const gate of circuit.gates) {
      const [p, q] = gate.in;
      switch (gate.op) {
        case 'IN': {
          const owner = gate.owner === 'A' ? A : B;
          const other = gate.owner === 'A' ? B : A;
          const r = owner.coins.bit(`mask:${gate.id}`);
          const m = send('online', owner.id, 'input-share', [], String(r), gate.id);
          if (other === A) {
            aliceCheck('input-shares', isBit(m.data), `Bob’s share of ${gate.id} is not a single bit`);
            counts.inputShares++;
          }
          owner.set(gate.id, bitOf(owner.input, gate.bit!) ^ r, 0);
          other.set(gate.id, Number(m.data), m.flow);
          break;
        }
        case 'XOR':
          for (const P of [A, B]) P.set(gate.id, P.get(p) ^ P.get(q), Math.max(P.at(p), P.at(q)));
          break;
        case 'NOT':
          A.set(gate.id, A.get(p) ^ 1, A.at(p));
          B.set(gate.id, B.get(p), B.at(p));
          break;
        case 'AND':
          if (mode === 'ot') andByOt(gate);
          else andByBeaver(gate);
          break;
      }
    }

    function andByOt(gate: Gate): void {
      const [p, q] = gate.in;
      const k = andIndex.get(gate.id)!;
      // Bob, the receiver: his choice is his two shares.
      const xB = B.get(p), yB = B.get(q);
      const choice = 2 * xB + yB;
      const x = B.coins.scalar(`ot-x:${gate.id}`, { choice });
      const ch = receiverChoose(fromHexStr(setupMsg!.data), choice, 4, x);
      const mR = send('online', 'B', 'ot-choose', [B.at(p), B.at(q), setupMsg!.flow], toHex(ch.R), gate.id);
      // Alice, the sender: checks R, then offers her table under the four keys.
      aliceCheck('ot-once', !counts.otGates.has(gate.id) && andIndex.has(gate.id), `a second OT choice for ${gate.id}`);
      counts.otGates.add(gate.id);
      decodeFor('A', 'ot-points', mR.data);
      counts.rPoints++;
      const xA = A.get(p), yA = A.get(q);
      const s = A.coins.bit(`and-s:${gate.id}`, { xA, yA });
      const table = [0, 1, 2, 3].map((j) => s ^ ((xA ^ (j >> 1)) & (yA ^ (j & 1))));
      const { keys, points } = senderKeys(setup!, fromHexStr(mR.data), 4, SESSION.and, k);
      const pads = keys.map(padBit);
      const cts = table.map((t, j) => t ^ pads[j]);
      const mT = send('online', 'A', 'ot-table', [mR.flow, A.at(p), A.at(q)], cts.join(''), gate.id);
      A.set(gate.id, s, Math.max(A.at(p), A.at(q)));
      // Bob opens the one entry his key unlocks.
      bobCheck(isBit(mT.data, 4), 'ot-table', 'an OT table from Alice is not four bits');
      const kR = receiverKey(x, fromHexStr(setupMsg!.data), ch.R, SESSION.and, k);
      const z = Number(mT.data[choice]) ^ padBit(kR);
      B.set(gate.id, z, mT.flow);
      otOnline++;
      ots.push({ gate: gate.id, index: k, choice, x: x.toString(16), R: mR.data, table, keys: keys.map(toHex), points: points.map(toHex), pads, ciphertexts: cts, receiverKey: toHex(kR), aliceShare: s, bobShare: B.get(gate.id) });
    }

    function andByBeaver(gate: Gate): void {
      const [p, q] = gate.in;
      const t = tripleState.get(gate.id)!;
      const dA = A.get(p) ^ t.uA, eA = A.get(q) ^ t.vA;
      const dB = B.get(p) ^ t.uB, eB = B.get(q) ^ t.vB;
      const mA = send('online', 'A', 'open', [A.at(p), A.at(q)], `${dA}${eA}`, gate.id);
      const mB = send('online', 'B', 'open', [B.at(p), B.at(q)], `${dB}${eB}`, gate.id);
      aliceCheck('openings', isBit(mB.data, 2) && !counts.opens.has(gate.id), `Bob’s opening for ${gate.id} is not two bits, or came twice`);
      counts.opens.add(gate.id);
      const d = dA ^ Number(mB.data[0]), e = eA ^ Number(mB.data[1]);
      const dBob = Number(mA.data[0]) ^ dB, eBob = Number(mA.data[1]) ^ eB;
      A.set(gate.id, t.wA ^ (d & t.vA) ^ (e & t.uA) ^ (d & e), Math.max(A.at(p), A.at(q), mB.flow));
      B.set(gate.id, t.wB ^ (dBob & t.vB) ^ (eBob & t.uB), Math.max(B.at(p), B.at(q), mA.flow));
      triples.push({ gate: gate.id, ...t, d, e });
    }

    if (mode === 'ot' && ands.length > 0) {
      checks.push({ key: 'ot-points', ok: true, enforced: true, text: `Every OT point Bob sent (${counts.rPoints} of them) decodes as a ristretto255 element and is not the identity` });
      checks.push({ key: 'ot-once', ok: true, enforced: true, text: `Exactly one OT choice for each of the ${ands.length} AND gates, each for a gate of this circuit` });
    }
    if (mode === 'beaver' && ands.length > 0) checks.push({ key: 'openings', ok: true, enforced: true, text: `Bob opened d and e once for each of the ${ands.length} AND gates, as bits` });
    aliceCheck('input-shares', counts.inputShares === 4, 'Bob did not send one share of each of his 4 input bits');
    checks.splice(1, 0, { key: 'input-shares', ok: true, enforced: true, text: 'Bob sent Alice one share of each of his 4 input bits, each a single bit' });

    // ── Outputs ──
    const outA: number[] = [], outB: number[] = [];
    for (const w of circuit.outputs) {
      const ma = send('online', 'A', 'output-share', [A.at(w)], String(A.get(w)), w);
      const mb = send('online', 'B', 'output-share', [B.at(w)], String(B.get(w)), w);
      aliceCheck('output-shares', isBit(mb.data), `Bob’s output share of ${w} is not a single bit`);
      counts.outputShares++;
      outA.push(A.get(w) ^ Number(mb.data));
      outB.push(B.get(w) ^ Number(ma.data));
    }
    checks.push({ key: 'output-shares', ok: counts.outputShares === circuit.outputs.length, enforced: true, text: `Bob sent one output share for each of the ${circuit.outputs.length} output wire${circuit.outputs.length === 1 ? '' : 's'}, each a single bit` });
    return finish(fromBits(outA), fromBits(outB));
  } catch (e) {
    if (!(e instanceof Abort)) throw e;
    aborted = { by: e.by, check: e.check, reason: e.message };
    return finish(null, null);
  }

  function finish(aliceOutput: number | null, bobOutput: number | null): RunResult {
    const layers = andLayers(circuit);
    const plainV = evaluatePlain(circuit, a, b);
    const wires: WireRow[] = circuit.gates.map((g) => ({
      id: g.id, op: g.op, in: g.in, layer: layers.get(g.id)!,
      alice: A.share.has(g.id) ? A.get(g.id) : null,
      bob: B.share.has(g.id) ? B.get(g.id) : null,
      plain: plainV.get(g.id)!,
    }));
    const online = messages.filter((m) => m.phase === 'online');
    return {
      circuit: circuitId, mode, a, b, messages, wires, ots, triples, checks, aborted,
      setup: setup ? { S: toHex(setup.S), y: setup.y.toString(16) } : null,
      aliceOutput, bobOutput, plain: plainOutput(circuit, a, b),
      onlineFlows: Math.max(0, ...online.map((m) => m.flow)),
      offlineFlows,
      otCount: { offline: otOffline, online: otOnline, n: mode === 'ot' ? 4 : 2 },
      flips: [...flips],
    };
  }
}

function fromHexStr(h: string): Uint8Array {
  return Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
}

/**
 * senderSetup draws its scalar through a RandomBytes; here the party's coin source has
 * already chosen the scalar, so hand it over as the 64 little-endian bytes it reduces to.
 */
function scalarBytes(k: bigint): (n: number) => Uint8Array {
  return (n) => {
    const out = new Uint8Array(n);
    let v = k;
    for (let i = 0; i < n; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
    return out;
  };
}

/** The messages a party received, as it saw them. */
export const viewOf = (r: RunResult, who: PartyId): Msg[] => r.messages.filter((m) => m.to === who);

export { andCount };
