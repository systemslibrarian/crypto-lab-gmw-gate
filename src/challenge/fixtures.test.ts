/**
 * Shared browser/Python fixtures: real games the page ran (semi-honest GMW with real
 * Chou–Orlandi OTs; the MAC-checked comparison) with the views the worked program and
 * the control were shown, their answers and whether they won. The Python kit replays
 * the views through its own programs and must give the same answers, and checks each
 * view's arithmetic with its own adder.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, GAME_BYTES, createGmwGame, inputsOf, type ExerciseId } from './gmw-game';
import { control, worked } from './strategies';

const FILE = resolve('python/fixtures/cases.json');
const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

async function record(id: ExerciseId, strategy: typeof worked, bytes: Uint8Array) {
  const game = await createGmwGame(id, { randomBytes: () => bytes });
  const views: unknown[] = [];
  const oracle = { run: async (d: unknown) => { const v = await game.oracles.run(d); views.push(v); return v; } };
  const answer = await strategy(oracle);
  return { views, answer: answer.s, won: (await game.finish(answer)).won };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: real games, the views each program saw, its answer and the outcome', async () => {
    if (process.env.WRITE_FIXTURES) {
      const cases = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2, 3]) {
          const bytes = Uint8Array.from({ length: GAME_BYTES }, () => (s * 83 + id.length * 29) & 255);
          const { a, b } = inputsOf(bytes);
          cases.push({ exercise: id, bytes: hex(bytes), a, b, worked: await record(id, worked, bytes), control: await record(id, control, bytes) });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { cases: { exercise: ExerciseId; bytes: string; a: number; b: number; worked: { views: unknown[]; answer: number; won: boolean }; control: { views: unknown[]; answer: number; won: boolean } }[] };
    expect(data.cases).toHaveLength(9);
    for (const c of data.cases) {
      let i = 0;
      const replay = { run: async () => c.worked.views[i++] };
      expect((await worked(replay)).s, c.exercise).toBe(c.worked.answer);
      let j = 0;
      expect((await control({ run: async () => c.control.views[j++] })).s).toBe(c.control.answer);
      expect(c.control.answer).toBe(c.a + c.b);
      expect(c.control.won).toBe(false);
    }
    expect(data.cases.map((c) => c.worked.won)).toEqual([true, true, true, true, true, true, false, false, false]);
    expect(data.cases.filter((c) => c.worked.won).map((c) => c.worked.answer)).toEqual(data.cases.filter((c) => c.worked.won).map((c) => (c.a + c.b) ^ 16));
  });
});
