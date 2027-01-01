import { describe, expect, it } from 'vitest';
import { CLOSED_MESSAGE, EXERCISES, FIRST_MESSAGE, GAME_BYTES, RETURN_MESSAGE, ROUNDS_MESSAGE, RUN_MESSAGE, WIRES, createGmwGame, inputsOf, unexplained, type ExerciseId } from './gmw-game';
import { control, worked } from './strategies';

const fixed = (seed: number) => ({ randomBytes: (n: number) => Uint8Array.from({ length: n }, (_, i) => (seed * 37 + i * 11 + 5) & 255) });
async function play(id: ExerciseId, strategy: typeof worked, seed: number): Promise<boolean> {
  const game = await createGmwGame(id, fixed(seed));
  return (await game.finish(await strategy(game.oracles as never))).won;
}

describe('The GMW Challenge', () => {
  it('the worked program wins exactly as predicted: semi-honest 1, output-unchecked 1, authenticated 0', async () => {
    const expected: Record<ExerciseId, boolean> = { 'semi-honest': true, 'output-unchecked': true, authenticated: false };
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) for (const seed of [1, 2, 3]) expect(await play(id, worked, seed), `${id} ${seed}`).toBe(expected[id]);
  });

  it('the control — follow the protocol — never wins: an honest sum is always explained by some input', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) for (const seed of [1, 4]) expect(await play(id, control, seed), id).toBe(false);
  });

  it('the view: Bob’s share of every adder wire, the output shares each way, and whether Alice aborted', async () => {
    const g = await createGmwGame('semi-honest', fixed(4));
    const { a, b } = inputsOf(fixed(4).randomBytes(GAME_BYTES));
    const v = (await g.oracles.run({ flip: [] })) as Record<string, any>;
    expect(Object.keys(v.wires)).toEqual([...WIRES]);
    expect(v.b).toBe(b);
    const sum = v.aliceOutputShares.reduce((acc: number, x: number, i: number) => acc | ((x ^ v.sentOutputShares[i]) << i), 0);
    expect(sum).toBe(a + b);
    expect(v).toMatchObject({ aborted: false, abortReason: null, exercise: 'semi-honest', macs: false, outputChecked: false });
    const au = await createGmwGame('authenticated', fixed(4));
    const w = (await au.oracles.run({ flip: ['s4'] })) as Record<string, any>;
    expect(w).toMatchObject({ aborted: true, macs: true, outputChecked: true });
    expect(w.abortReason).toContain('s4');
  });

  it('wins only when Alice accepted, the answer is her output, and no input explains it', async () => {
    expect(unexplained(9, 30)).toBe(true);
    expect(unexplained(9, 14)).toBe(false);
    expect(unexplained(9, 8)).toBe(true);
    expect(unexplained(9, 24)).toBe(false);
    // Flip s0 only: Alice outputs (a + b) ⊕ 1, which b ⊕ 1 (or b − 1) explains — not a win.
    const g = await createGmwGame('semi-honest', fixed(6));
    const v = (await g.oracles.run({ flip: ['s0'] })) as Record<string, any>;
    const s = v.aliceOutputShares.reduce((acc: number, x: number, i: number) => acc | ((x ^ v.sentOutputShares[i]) << i), 0);
    expect((await g.finish({ s })).won).toBe(false);
    // The right flip, a wrong report.
    const h = await createGmwGame('semi-honest', fixed(6));
    await h.oracles.run({ flip: ['s4'] });
    expect((await h.finish({ s: 0 })).won).toBe(false);
  });

  it('fails closed: a bad deviation, a second run, an answer first, a malformed answer, sticky failure, a closed game', async () => {
    for (const bad of [5, 'x', ['s4'], { flip: 's4' }, { flip: ['zz'] }, { flip: ['s4', 's4'] }, { tag: 'XYZ' }, { tag: '0011' }, { flip: [], other: 1 }, null]) {
      const g = await createGmwGame('semi-honest', fixed(1));
      await expect(g.oracles.run(bad), JSON.stringify(bad)).rejects.toThrow(RUN_MESSAGE);
      await expect(g.oracles.run({})).rejects.toThrow(RUN_MESSAGE);
    }
    for (const ok of [undefined, [], {}, { flip: ['s4'], tag: '00112233445566aa' }]) {
      const g = await createGmwGame('output-unchecked', fixed(1));
      await expect(g.oracles.run(ok)).resolves.toBeTruthy();
    }
    const once = await createGmwGame('semi-honest', fixed(1));
    await once.oracles.run({});
    await expect(once.oracles.run({})).rejects.toThrow(ROUNDS_MESSAGE);
    await expect(once.finish({ s: 1 })).rejects.toThrow(ROUNDS_MESSAGE);
    await expect((await createGmwGame('semi-honest', fixed(1))).finish({ s: 1 })).rejects.toThrow(FIRST_MESSAGE);
    for (const bad of [{ s: -1 }, { s: 32 }, { s: 1.5 }, { s: '1' }, { x: 1 }, { s: 1, t: 2 }, null, 5]) {
      const g = await createGmwGame('semi-honest', fixed(1));
      await g.oracles.run({});
      await expect(g.finish(bad as never)).rejects.toThrow(RETURN_MESSAGE);
    }
    const done = await createGmwGame('semi-honest', fixed(1));
    await done.oracles.run({});
    await done.finish({ s: 0 });
    await expect(done.oracles.run({})).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('draws exactly one random byte per game — a is its high half, b its low half — and refuses a bad random source', async () => {
    let calls = 0;
    await createGmwGame('semi-honest', { randomBytes: (n) => { calls++; expect(n).toBe(GAME_BYTES); return new Uint8Array(n); } });
    expect(calls).toBe(1);
    expect(GAME_BYTES).toBe(1);
    expect(inputsOf(Uint8Array.from([0x9c]))).toEqual({ a: 9, b: 12 });
    await expect(createGmwGame('semi-honest', { randomBytes: () => new Uint8Array(3) })).rejects.toThrow('invalid byte string');
  });
});
