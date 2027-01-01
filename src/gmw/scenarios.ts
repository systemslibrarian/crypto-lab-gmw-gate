/**
 * The exhibits' runs that are not a whole circuit: one AND gate opened up (exhibit 02)
 * and the cost comparison (exhibit 03). Every OT is a real Chou–Orlandi OT.
 */
import { CIRCUITS, CIRCUIT_IDS, andCount, andDepth, type CircuitId, type Gate } from './circuit';
import { receiverChoose, receiverKey, sameR, senderKeys, senderSetup, padBit, SESSION } from '../ot/chouOrlandi';
import { randomScalar, toHex, webRandom, type RandomBytes } from '../ot/group';
import { freshCoins, runGmw, type Mode, type TripleRecord } from './protocol';

export interface OneAnd {
  readonly xA: number; readonly yA: number; readonly xB: number; readonly yB: number;
  readonly s: number;
  readonly y: string;
  readonly S: string;
  readonly choice: number;
  readonly x: string;
  readonly R: string;
  readonly table: number[];
  readonly points: string[];
  readonly keys: string[];
  readonly pads: number[];
  readonly ciphertexts: number[];
  readonly receiverKey: string;
  readonly zA: number;
  readonly zB: number;
  /** Lemma 1: for each choice c′, the x′ that gives the same R, and whether it does. */
  readonly lemma: { readonly c: number; readonly x: string; readonly sameR: boolean }[];
}

/** One AND gate: Alice holds (xA, yA), Bob (xB, yB); Bob takes one of Alice's four entries by OT. */
export function oneAnd(xA: number, yA: number, xB: number, yB: number, random: RandomBytes = webRandom): OneAnd {
  for (const v of [xA, yA, xB, yB]) if (v !== 0 && v !== 1) throw new RangeError('every share is a single bit');
  const setup = senderSetup(random);
  const s = random(1)[0] & 1;
  const table = [0, 1, 2, 3].map((j) => s ^ ((xA ^ (j >> 1)) & (yA ^ (j & 1))));
  const choice = 2 * xB + yB;
  const x = randomScalar(random);
  const { R } = receiverChoose(setup.S, choice, 4, x);
  const { keys, points } = senderKeys(setup, R, 4, SESSION.and, 0);
  const pads = keys.map(padBit);
  const ciphertexts = table.map((t, j) => t ^ pads[j]);
  const kR = receiverKey(x, setup.S, R, SESSION.and, 0);
  const zB = ciphertexts[choice] ^ padBit(kR);
  const lemma = [0, 1, 2, 3].map((c) => {
    const x2 = sameR(x, setup.y, choice, c);
    return { c, x: x2.toString(16), sameR: toHex(receiverChoose(setup.S, c, 4, x2).R) === toHex(R) };
  });
  return {
    xA, yA, xB, yB, s, y: setup.y.toString(16), S: toHex(setup.S), choice, x: x.toString(16), R: toHex(R),
    table, points: points.map(toHex), keys: keys.map(toHex), pads, ciphertexts, receiverKey: toHex(kR), zA: s, zB, lemma,
  };
}

export interface CostRow {
  readonly circuit: CircuitId;
  readonly mode: Mode;
  readonly ands: number;
  readonly depth: number;
  readonly otsOffline: number;
  readonly otsOnline: number;
  readonly otN: 2 | 4;
  readonly flowsOffline: number;
  readonly flowsOnline: number;
  readonly output: number | null;
  readonly plain: number;
  readonly gates: readonly Gate[];
}

export interface CostRun {
  readonly a: number;
  readonly b: number;
  readonly rows: CostRow[];
  /** The adder's first Beaver multiplication, opened up. */
  readonly triple: TripleRecord & { readonly zA: number; readonly zB: number; readonly x: number; readonly yv: number };
}

export function costs(a: number, b: number, random: RandomBytes = webRandom): CostRun {
  const rows: CostRow[] = [];
  let triple: CostRun['triple'] | null = null;
  for (const id of CIRCUIT_IDS) {
    for (const mode of ['ot', 'beaver'] as Mode[]) {
      const r = runGmw(id, a, b, { mode, coinsA: freshCoins(random), coinsB: freshCoins(random) });
      rows.push({
        circuit: id, mode, ands: andCount(CIRCUITS[id]), depth: andDepth(CIRCUITS[id]),
        otsOffline: r.otCount.offline, otsOnline: r.otCount.online, otN: r.otCount.n,
        flowsOffline: r.offlineFlows, flowsOnline: r.onlineFlows,
        output: r.aliceOutput, plain: r.plain, gates: CIRCUITS[id].gates,
      });
      if (id === 'add4' && mode === 'beaver') {
        const t = r.triples[0];
        const w = r.wires.find((x) => x.id === t.gate)!;
        const [p, q] = w.in.map((i) => r.wires.find((x) => x.id === i)!.plain);
        triple = { ...t, zA: w.alice!, zB: w.bob!, x: p, yv: q };
      }
    }
  }
  return { a, b, rows, triple: triple! };
}
