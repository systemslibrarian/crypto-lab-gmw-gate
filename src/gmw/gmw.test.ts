import { describe, expect, it } from 'vitest';
import { CIRCUITS, CIRCUIT_IDS, andCount, andDepth, evaluatePlain, parseNibble, plainOutput, type CircuitId } from './circuit';
import { freshCoins, runGmw, viewOf, type Mode } from './protocol';
import { runAuthenticated } from './auth';
import { twoWorlds } from './views';
import { sameR } from '../ot/chouOrlandi';
import { seededBytes } from '../testing/seeded';

const coins = (seed: number) => ({ coinsA: freshCoins(seededBytes(seed)), coinsB: freshCoins(seededBytes(seed + 1000)) });
/** The functions, written from the brief (Fact 8) with integer arithmetic. */
const SPEC: Record<CircuitId, (a: number, b: number) => number> = { gt4: (a, b) => Number(a > b), add4: (a, b) => a + b, eq4: (a, b) => Number(a === b) };
/** A sample of 48 input pairs: the corners and a seeded spread. */
const PAIRS: [number, number][] = [[0, 0], [15, 15], [0, 15], [15, 0], [9, 5], [11, 6], [7, 7], [8, 7], ...Array.from({ length: 40 }, (_, i): [number, number] => [(i * 7 + 3) % 16, (i * 11 + 5) % 16])];

describe('circuits (Fact 8)', () => {
  it('all three equal plain integer arithmetic on all 256 input pairs', () => {
    for (const id of CIRCUIT_IDS) for (let a = 0; a < 16; a++) for (let b = 0; b < 16; b++) expect(plainOutput(CIRCUITS[id], a, b), `${id} ${a} ${b}`).toBe(SPEC[id](a, b));
  });
  it('AND counts and depths: comparison 4 and 4, adder 4 and 4, equality 3 and 2', () => {
    expect(CIRCUIT_IDS.map((id) => [andCount(CIRCUITS[id]), andDepth(CIRCUITS[id])])).toEqual([[4, 4], [4, 4], [3, 2]]);
  });
  it('FAIL-CLOSED: an input that is not a whole number from 0 to 15 is refused', () => {
    for (const t of ['16', '-1', '1.5', 'x', '', '007']) expect(parseNibble(t), t).toBeNull();
    expect(parseNibble(' 9 ')).toBe(9);
    expect(() => runGmw('add4', 16, 0)).toThrow('a must be a whole number from 0 to 15');
    expect(() => runGmw('add4', 0, 1.5)).toThrow('b must be a whole number from 0 to 15');
    expect(() => runGmw('add4', 0, 0, { flips: ['zz'] })).toThrow('no wire zz');
  });
});

describe('the AND gate by 1-out-of-4 OT (Fact 2)', () => {
  it('all 16 share patterns: s ⊕ T[xB, yB] = (xA ⊕ xB) ∧ (yA ⊕ yB), checked by an independent loop', () => {
    for (let pat = 0; pat < 16; pat++) {
      const [xA, yA, xB, yB] = [pat >> 3 & 1, pat >> 2 & 1, pat >> 1 & 1, pat & 1];
      for (const s of [0, 1]) {
        const T = [[0, 0], [0, 1], [1, 0], [1, 1]].map(([i, j]) => s ^ ((xA ^ i) & (yA ^ j)));
        expect(s ^ T[2 * xB + yB]).toBe((xA ^ xB) & (yA ^ yB));
      }
    }
  });
  it('in a real run, every OT table is that table and Bob’s share is the entry he chose', () => {
    const r = runGmw('gt4', 11, 6, coins(1));
    expect(r.ots).toHaveLength(4);
    for (const o of r.ots) {
      const [p, q] = CIRCUITS.gt4.gates.find((g) => g.id === o.gate)!.in;
      const xA = r.wires.find((w) => w.id === p)!.alice!, yA = r.wires.find((w) => w.id === q)!.alice!;
      expect(o.table).toEqual([0, 1, 2, 3].map((j) => o.aliceShare ^ ((xA ^ (j >> 1)) & (yA ^ (j & 1)))));
      expect(o.bobShare).toBe(o.table[o.choice]);
      expect(o.ciphertexts).toEqual(o.table.map((t, j) => t ^ o.pads[j]));
    }
  });
});

describe('GMW runs (Facts 1, 6)', () => {
  for (const mode of ['ot', 'beaver'] as Mode[]) {
    it(`${mode}: all three circuits, 48 input pairs each, output and every wire recombine to the plain value`, () => {
      let seed = mode === 'ot' ? 100 : 500;
      for (const id of CIRCUIT_IDS) for (const [a, b] of PAIRS) {
        const r = runGmw(id, a, b, { mode, ...coins(seed++) });
        expect(r.aborted).toBeNull();
        expect(r.aliceOutput, `${mode} ${id} ${a} ${b}`).toBe(SPEC[id](a, b));
        expect(r.bobOutput).toBe(SPEC[id](a, b));
        const plain = evaluatePlain(CIRCUITS[id], a, b);
        for (const w of r.wires) expect(w.alice! ^ w.bob!, `${id} ${w.id}`).toBe(plain.get(w.id));
      }
    }, 30_000); // 144 protocol runs; the 5 s default timed out on a loaded shared machine
  }
  it('Beaver: every triple satisfies w = u ∧ v, and d, e are x ⊕ u, y ⊕ v', () => {
    const r = runGmw('add4', 9, 5, { mode: 'beaver', ...coins(7) });
    expect(r.triples).toHaveLength(4);
    for (const t of r.triples) {
      expect(t.wA ^ t.wB).toBe((t.uA ^ t.uB) & (t.vA ^ t.vB));
      const [p, q] = CIRCUITS.add4.gates.find((g) => g.id === t.gate)!.in;
      const val = (w: string) => r.wires.find((x) => x.id === w)!.plain;
      expect(t.d).toBe(val(p) ^ t.uA ^ t.uB);
      expect(t.e).toBe(val(q) ^ t.vA ^ t.vB);
    }
  });
  it('input shares: every input share the owner sends is its mask, and the owner keeps x ⊕ r', () => {
    const r = runGmw('add4', 9, 5, coins(2));
    for (const m of r.messages.filter((x) => x.kind === 'input-share')) {
      const w = r.wires.find((x) => x.id === m.gate)!;
      const kept = m.from === 'A' ? w.alice : w.bob;
      expect(Number(m.data) ^ kept!).toBe(w.plain);
    }
  });
});

describe('rounds and OTs per AND depth (Fact 7), counted from the transcript', () => {
  it('OT: 2d + 2 flows and one 1-out-of-4 OT per AND; Beaver: 3 offline flows, d + 2 online, two 1-out-of-2 OTs per AND', () => {
    const want: Record<CircuitId, { ot: [number, number]; beaver: [number, number, number] }> = {
      gt4: { ot: [10, 4], beaver: [3, 6, 8] }, add4: { ot: [10, 4], beaver: [3, 6, 8] }, eq4: { ot: [6, 3], beaver: [3, 4, 6] },
    };
    for (const id of CIRCUIT_IDS) {
      const o = runGmw(id, 5, 9, coins(3));
      expect([o.onlineFlows, o.otCount.online], id).toEqual(want[id].ot);
      expect(o.otCount).toMatchObject({ offline: 0, n: 4 });
      const bv = runGmw(id, 5, 9, { mode: 'beaver', ...coins(4) });
      expect([bv.offlineFlows, bv.onlineFlows, bv.otCount.offline], id).toEqual(want[id].beaver);
      expect(bv.otCount).toMatchObject({ online: 0, n: 2 });
    }
  });
  it('a message never comes before what it depends on: each OT table follows its R, each R follows the setup', () => {
    const r = runGmw('add4', 3, 12, coins(5));
    for (const t of r.messages.filter((m) => m.kind === 'ot-table')) {
      const R = r.messages.find((m) => m.kind === 'ot-choose' && m.gate === t.gate)!;
      expect(t.flow).toBe(R.flow + 1);
    }
    const S = r.messages.find((m) => m.kind === 'ot-setup')!;
    expect(S.flow).toBe(1);
    expect(Math.min(...r.messages.filter((m) => m.kind === 'ot-choose').map((m) => m.flow))).toBe(2);
  });
});

describe('views (Fact 9)', () => {
  it('Alice’s view, a = 11, b = 6: byte-identical for all eleven b′ = 0…10, and Bob’s shares really differ', () => {
    const v = twoWorlds('gt4', 'A', 11, 6, seededBytes(9));
    const same = v.rows.filter((r) => r.sameOutput);
    expect(same.map((r) => r.alt)).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    for (const r of same) expect(r.identical, `b′ = ${r.alt}`).toBe(true);
    expect(same.filter((r) => r.alt !== 6).every((r) => r.otherSharesDiffer)).toBe(true);
  });
  it('Bob’s view, a = 11, b = 6: nine a′ = 7…15; everything he decrypts is identical, any difference is in entries he cannot open', () => {
    const v = twoWorlds('gt4', 'B', 11, 6, seededBytes(10));
    const same = v.rows.filter((r) => r.sameOutput);
    expect(same.map((r) => r.alt)).toEqual([7, 8, 9, 10, 11, 12, 13, 14, 15]);
    for (const r of same) expect(r.differing, `a′ = ${r.alt}`).toBe(r.unopenedDiffs);
    expect(same.find((r) => r.alt === 11)!.identical).toBe(true);
  });
  // Review G1 (2027-01-01): the coin change behind Alice's reruns is one-to-one, so uniform coins stay uniform.
  it('review G1: the rerun coin change x ↦ x + (c − c′)·y is one-to-one — mapping back with (c′, c) returns x', () => {
    const v = twoWorlds('gt4', 'A', 11, 6, seededBytes(11));
    const y = BigInt(`0x${v.base.setup!.y}`);
    for (const o of v.base.ots) {
      const x = BigInt(`0x${o.x}`);
      for (let c2 = 0; c2 < 4; c2++) {
        const x2 = sameR(x, y, o.choice, c2);
        expect(sameR(x2, y, c2, o.choice)).toBe(x);
        if (c2 !== o.choice) expect(x2).not.toBe(x);
      }
    }
  });
  it('the view is what the party received, and nothing else', () => {
    const r = runGmw('eq4', 7, 7, coins(6));
    expect(viewOf(r, 'A').every((m) => m.to === 'A' && m.from === 'B')).toBe(true);
    expect(viewOf(r, 'A').length + viewOf(r, 'B').length).toBe(r.messages.length);
  });
});

describe('a party that lies (the negative claim, Fact 11)', () => {
  it('semi-honest GMW: Bob flips s4; every check Alice makes is enforced and passes, and she outputs 30 instead of 14', () => {
    const r = runGmw('add4', 9, 5, { flips: ['s4'], ...coins(8) });
    expect(r.aborted).toBeNull();
    expect(r.checks.map((c) => c.key)).toEqual(['circuit', 'input-shares', 'ot-points', 'ot-once', 'output-shares']);
    expect(r.checks.every((c) => c.ok && c.enforced)).toBe(true);
    expect(r.aliceOutput).toBe(30);
    expect(r.plain).toBe(14);
  });
  it('flipping s4 always gives an output no input of Bob’s explains (all 256 pairs, plain arithmetic)', () => {
    for (let a = 0; a < 16; a++) for (let b = 0; b < 16; b++) {
      const s = (a + b) ^ 16;
      expect(s - a < 0 || s - a > 15).toBe(true);
    }
  });
  it('MAC-checked comparison: honest runs give the plain result; the same flip aborts; without the output check it is accepted', () => {
    for (const [a, b] of PAIRS.slice(0, 12)) expect(runAuthenticated('add4', a, b, { random: seededBytes(a * 16 + b) }).aliceOutput).toBe(a + b);
    const caught = runAuthenticated('add4', 9, 5, { flips: ['s4'], random: seededBytes(1) });
    expect(caught.aborted?.wire).toBe('s4');
    expect(caught.aliceOutput).toBeNull();
    const missed = runAuthenticated('add4', 9, 5, { flips: ['s4'], checkOutput: false, random: seededBytes(1) });
    expect(missed.aborted).toBeNull();
    expect(missed.aliceOutput).toBe(30);
  });
  it('MAC-checked comparison: a flip inside the circuit is caught at the next opening; a tag equal to Δ_A passes the check', () => {
    expect(runAuthenticated('add4', 9, 5, { flips: ['t2'], random: seededBytes(2) }).aborted?.wire).toBe('v2 (d)');
    const delta = runAuthenticated('add4', 9, 5, { random: seededBytes(3) }).deltaA;
    const forged = runAuthenticated('add4', 9, 5, { flips: ['s4'], tag: delta, random: seededBytes(3) });
    expect(forged.aborted).toBeNull();
    expect(forged.aliceOutput).toBe(30);
    expect(() => runAuthenticated('add4', 9, 5, { tag: 'XYZ' })).toThrow('16 lowercase hex');
  });
});
