/**
 * "Two worlds, one view": the privacy claim of semi-honest GMW, computed.
 *
 * A party's view is what it received. Take a real run with inputs (a, b). For another
 * input of the OTHER party that gives the same output, find coins for that party which
 * make a second real run hand the first party exactly the same messages, then run it.
 *
 *  - Alice's view, Bob's input b′. Keep every coin of Alice's. Keep Bob's input-share
 *    masks, so Alice receives the same shares of b′ as she did of b. For each AND gate,
 *    Bob's choice becomes c′ (his shares differ); take x′ = x + (c − c′)·y so that
 *    c′S + x′B = R — Chou–Orlandi's Lemma 1. Alice's view is then byte-identical: R is
 *    the same point, and the output shares are the same because the output is.
 *  - Bob's view, Alice's input a′. Keep Bob's coins, Alice's y and her input masks. For
 *    each AND gate choose Alice's share s′ so that the ONE entry Bob decrypts is
 *    unchanged: s′ = m ⊕ ((xA′ ⊕ xB) ∧ (yA′ ⊕ yB)). Everything Bob can decrypt is then
 *    identical; the other three table entries may differ, but their keys are H(yR − jT),
 *    which Bob cannot compute without solving CDH in ristretto255. That is where this
 *    half of the guarantee is computational rather than perfect, and the page says so.
 *
 * Solving for coins needs both parties' secrets (y, x). It is the proof's bookkeeping,
 * done by the lab — not something either party could do.
 */
import { CIRCUITS, plainOutput, type CircuitId, type PartyId } from './circuit';
import { sameR } from '../ot/chouOrlandi';
import { freshCoins, recording, runGmw, viewOf, type Coins, type Msg, type RunResult } from './protocol';
import { webRandom, type RandomBytes } from '../ot/group';

export interface ViewRow {
  /** The other party's alternative input. */
  readonly alt: number;
  readonly sameOutput: boolean;
  /** Messages the viewer received in the second world: same count, and byte-identical except where noted. */
  readonly identical: boolean | null;
  readonly messages: number;
  readonly differing: number;
  /** Differences only in OT table entries the viewer could not open. */
  readonly unopenedDiffs: number;
  readonly otherSharesDiffer: boolean | null;
}

export interface ViewsRun {
  readonly circuit: CircuitId;
  readonly viewer: PartyId;
  readonly a: number;
  readonly b: number;
  readonly base: RunResult;
  readonly rows: ViewRow[];
  /** The viewer's messages in the first world, as data. */
  readonly view: Msg[];
}

const replay = (rec: { bits: Map<string, number>; scalars: Map<string, bigint> }, over: Partial<Coins> = {}): Coins => ({
  bit: (label, ctx) => (over.bit ? over.bit(label, ctx) : rec.bits.get(label)!),
  scalar: (label, ctx) => (over.scalar ? over.scalar(label, ctx) : rec.scalars.get(label)!),
});

export function twoWorlds(circuitId: CircuitId, viewer: PartyId, a: number, b: number, random: RandomBytes = webRandom): ViewsRun {
  const circuit = CIRCUITS[circuitId];
  const coinsA = recording(freshCoins(random));
  const coinsB = recording(freshCoins(random));
  const base = runGmw(circuitId, a, b, { mode: 'ot', coinsA, coinsB });
  const y = BigInt(`0x${base.setup!.y}`);
  const byGate = new Map(base.ots.map((o) => [o.gate, o]));
  const want = plainOutput(circuit, a, b);
  const rows: ViewRow[] = [];
  const view = viewOf(base, viewer);
  for (let alt = 0; alt < 16; alt++) {
    const sameOutput = viewer === 'A' ? plainOutput(circuit, a, alt) === want : plainOutput(circuit, alt, b) === want;
    if (!sameOutput) {
      rows.push({ alt, sameOutput, identical: null, messages: 0, differing: 0, unopenedDiffs: 0, otherSharesDiffer: null });
      continue;
    }
    let world2: RunResult;
    if (viewer === 'A') {
      const bobSolved = replay(coinsB, {
        scalar: (label, ctx) => {
          if (!label.startsWith('ot-x:')) return coinsB.scalars.get(label)!;
          const o = byGate.get(label.slice(5))!;
          return sameR(BigInt(`0x${o.x}`), y, o.choice, ctx!.choice!);
        },
      });
      world2 = runGmw(circuitId, a, alt, { mode: 'ot', coinsA: replay(coinsA), coinsB: bobSolved });
    } else {
      const aliceSolved = replay(coinsA, {
        bit: (label, ctx) => {
          if (!label.startsWith('and-s:')) return coinsA.bits.get(label)!;
          const o = byGate.get(label.slice(6))!;
          const xB = o.choice >> 1, yB = o.choice & 1;
          return o.bobShare ^ ((ctx!.xA! ^ xB) & (ctx!.yA! ^ yB));
        },
      });
      world2 = runGmw(circuitId, alt, b, { mode: 'ot', coinsA: aliceSolved, coinsB: replay(coinsB) });
    }
    const v2 = viewOf(world2, viewer);
    let differing = 0;
    let unopened = 0;
    v2.forEach((m, i) => {
      const m1 = view[i];
      if (!m1 || m1.kind !== m.kind || m1.gate !== m.gate || m1.flow !== m.flow) { differing++; return; }
      if (m1.data === m.data) return;
      differing++;
      if (m.kind === 'ot-table' && viewer === 'B') {
        const c = byGate.get(m.gate!)!.choice;
        if (m1.data[c] === m.data[c]) unopened++;
      }
    });
    if (v2.length !== view.length) differing++;
    const other = viewer === 'A' ? 'bob' : 'alice';
    rows.push({
      alt, sameOutput,
      identical: differing === 0,
      messages: v2.length,
      differing,
      unopenedDiffs: unopened,
      otherSharesDiffer: alt === (viewer === 'A' ? b : a) ? false : world2.wires.some((w, i) => w[other] !== base.wires[i][other]),
    });
  }
  return { circuit: circuitId, viewer, a, b, base, rows, view };
}
