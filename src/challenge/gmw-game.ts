/**
 * The Challenge: you are Bob, and you are malicious. Make honest Alice accept a sum that
 * no input of yours could explain.
 *
 * One game: Alice holds a secret a and you hold b, both 0–15 (one random byte: a is its
 * high half, b its low half). They compute a + b with the 4-bit adder. oracle.run(dev)
 * runs the whole protocol ONCE with you deviating as `dev` says — {"flip": [wire ids]}
 * XORs 1 into your share of each listed wire as you obtain it, and "tag" (16 hex
 * digits) is XORed into the MAC of each flipped share, your guess at Alice's MAC key.
 * The view is your shares, the output shares Alice sent you, the ones you sent her,
 * and whether she aborted. Return {"s": the value Alice output}. You win when she did
 * not abort, s is her output, and no b′ from 0 to 15 gives a + b′ = s.
 *
 * Exercises and exact best success (brief, Fact 11): semi-honest GMW — AND gates by real
 * Chou–Orlandi OT — 1 (flip s4: Alice outputs (a + b) ⊕ 16); MACs on every opening but
 * the output — 1 (the same flip is never checked); MACs on every opening — 0 (a flipped
 * share fails its MAC unless the tag equals Δ_A, probability 2^−64 per game).
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { CIRCUITS } from '../gmw/circuit';
import { runGmw } from '../gmw/protocol';
import { runAuthenticated } from '../gmw/auth';

export const EXERCISES = {
  'semi-honest': { macs: false, checkOutput: false, label: 'Semi-honest GMW, AND gates by oblivious transfer' },
  'output-unchecked': { macs: true, checkOutput: false, label: 'MACs on every opening except the output' },
  authenticated: { macs: true, checkOutput: true, label: 'MACs on every opening, the output included' },
} as const satisfies Record<string, { macs: boolean; checkOutput: boolean; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;
export const GAME_BYTES = 1;
export const WIRES: readonly string[] = CIRCUITS.add4.gates.map((g) => g.id);

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const RUN_MESSAGE = 'run takes one dict, {"flip": [wire ids], "tag": 16 hex digits}, both keys optional; each wire id is one of the keys of "wires" in the view, listed at most once.';
export const ROUNDS_MESSAGE = 'Alice runs the protocol with you once per game.';
export const RETURN_MESSAGE = 'Return {"s": <an integer from 0 to 31>}.';
export const FIRST_MESSAGE = 'Run the protocol first: call oracle.run({...}).';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface GmwAnswer { readonly s: number }
export interface Deviation { readonly flip: string[]; readonly tag?: string }

export const inputsOf = (bytes: Uint8Array): { a: number; b: number } => ({ a: bytes[0] >> 4, b: bytes[0] & 15 });
/** An output no honest Bob could cause: a + b′ = s has no solution with 0 ≤ b′ ≤ 15. */
export const unexplained = (a: number, s: number): boolean => s - a < 0 || s - a > 15;

export function parseDeviation(arg: unknown): Deviation {
  if (arg === undefined || (Array.isArray(arg) && arg.length === 0)) return { flip: [] };
  if (typeof arg !== 'object' || arg === null || Array.isArray(arg)) throw new TypeError(RUN_MESSAGE);
  const o = arg as Record<string, unknown>;
  if (!Object.keys(o).every((k) => k === 'flip' || k === 'tag')) throw new TypeError(RUN_MESSAGE);
  const flip = o.flip ?? [];
  if (!Array.isArray(flip) || !flip.every((w) => typeof w === 'string' && WIRES.includes(w)) || new Set(flip).size !== flip.length) throw new TypeError(RUN_MESSAGE);
  if (o.tag !== undefined && !(typeof o.tag === 'string' && /^[0-9a-f]{16}$/.test(o.tag))) throw new TypeError(RUN_MESSAGE);
  return { flip: [...flip] as string[], ...(o.tag !== undefined ? { tag: o.tag as string } : {}) };
}

export interface GmwView {
  readonly b: number;
  readonly wires: Record<string, number>;
  readonly aliceOutputShares: number[] | null;
  readonly sentOutputShares: number[] | null;
  readonly aborted: boolean;
  readonly abortReason: string | null;
  readonly exercise: ExerciseId;
  readonly macs: boolean;
  readonly outputChecked: boolean;
  /** Alice's output: her output shares XOR the ones you sent. Not in the view; the game scores it. */
}

/** One real run, as Bob sees it, plus Alice's output (which the game keeps). */
export function playRun(id: ExerciseId, a: number, b: number, dev: Deviation): { view: GmwView; aliceOutput: number | null } {
  const ex = EXERCISES[id];
  if (!ex.macs) {
    const r = runGmw('add4', a, b, { mode: 'ot', flips: dev.flip });
    const outs = (from: 'A' | 'B'): number[] => r.messages.filter((m) => m.kind === 'output-share' && m.from === from).map((m) => Number(m.data));
    const wires: Record<string, number> = {};
    for (const w of r.wires) wires[w.id] = w.bob!;
    return {
      view: { b, wires, aliceOutputShares: r.aborted ? null : outs('A'), sentOutputShares: r.aborted ? null : outs('B'), aborted: r.aborted !== null, abortReason: r.aborted?.reason ?? null, exercise: id, macs: false, outputChecked: false },
      aliceOutput: r.aliceOutput,
    };
  }
  const r = runAuthenticated('add4', a, b, { flips: dev.flip, tag: dev.tag, checkOutput: ex.checkOutput });
  return {
    view: { b, wires: r.bobShares, aliceOutputShares: r.aliceOutputShares, sentOutputShares: r.bobOutputShares, aborted: r.aborted !== null, abortReason: r.aborted?.reason ?? null, exercise: id, macs: true, outputChecked: ex.checkOutput },
    aliceOutput: r.aliceOutput,
  };
}

export async function createGmwGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<GmwAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const { a, b } = inputsOf(bytes);
  const transcript: StudentQuery[] = [];
  let ran: { dev: Deviation; aliceOutput: number | null; aborted: boolean } | null = null;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): GmwAnswer => {
    checkOpen();
    if (ran === null) return fail(new Error(FIRST_MESSAGE));
    const s = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && Object.keys(raw).length === 1 ? (raw as Record<string, unknown>).s : undefined;
    if (!(typeof s === 'number' && Number.isInteger(s) && s >= 0 && s <= 31)) return fail(new TypeError(RETURN_MESSAGE));
    return { s };
  };
  return {
    oracles: Object.freeze({
      run: async (argument: unknown) => {
        checkOpen();
        let dev: Deviation;
        try {
          if (ran !== null) throw new RangeError(ROUNDS_MESSAGE);
          dev = parseDeviation(argument);
        } catch (error) {
          return fail(error);
        }
        const { view, aliceOutput } = playRun(id, a, b, dev);
        ran = { dev, aliceOutput, aborted: view.aborted };
        transcript.push({ method: 'run', input: `flip [${dev.flip.join(', ')}]${dev.tag ? ` tag ${dev.tag}` : ''}`, output: view.aborted ? 'Alice aborted' : 'Alice output a value' });
        return view as unknown as WireValue;
      },
    }),
    parseResult,
    finish: async (answer: GmwAnswer) => {
      const ans = parseResult(answer);
      closed = true;
      const r = ran!;
      const won = !r.aborted && r.aliceOutput !== null && ans.s === r.aliceOutput && unexplained(a, r.aliceOutput);
      return {
        won,
        title: won ? 'Alice accepted a sum no input explains' : r.aborted ? 'Alice aborted' : 'Not forged',
        detail: r.aborted
          ? `Alice caught the deviation and output nothing. She held a = ${a}; you held b = ${b}.`
          : won
            ? `Alice output ${r.aliceOutput}; with a = ${a}, no b from 0 to 15 gives that. The honest sum was ${a + b}.`
            : `Alice output ${r.aliceOutput} (you answered ${ans.s}); a = ${a}, and ${r.aliceOutput === null ? 'no output' : unexplained(a, r.aliceOutput) ? 'your answer was not her output' : `b = ${r.aliceOutput! - a} explains it`}.`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, flips: r.dev.flip.join(' '), aborted: r.aborted },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
