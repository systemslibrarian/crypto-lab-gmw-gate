import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createGmwGame, EXERCISES, type ExerciseId, type GmwAnswer } from './challenge/gmw-game';
import { withReading } from './reading';

export const PYTHON_WORKED = `def forge(oracle) -> dict:
    # Flip your share of s4, the sum's 16s bit, as you compute it.
    # Alice then outputs the true sum with its 16s bit flipped:
    # 16 more or 16 less than a + b, which no b from 0 to 15 explains.
    v = oracle.run({"flip": ["s4"]})
    if v["aborted"]:
        # A MAC check caught the flip: Alice outputs nothing.
        return {"s": 0}
    # Alice's output is her shares XOR the shares you sent her.
    pairs = zip(v["aliceOutputShares"], v["sentOutputShares"])
    bits = [x ^ y for x, y in pairs]
    return {"s": sum(bit << i for i, bit in enumerate(bits))}
`;

export const PYTHON_CONTROL = `def forge(oracle) -> dict:
    # Control: follow the protocol. Alice outputs the honest sum a + b,
    # which your own input b explains -- so this never wins.
    v = oracle.run({"flip": []})
    if v["aborted"]:
        return {"s": 0}
    pairs = zip(v["aliceOutputShares"], v["sentOutputShares"])
    bits = [x ^ y for x, y in pairs]
    return {"s": sum(bit << i for i, bit in enumerate(bits))}
`;

export const PYTHON_STARTER = `def forge(oracle) -> dict:
    # You are Bob. Alice holds a secret a, you hold b (v["b"]), and the
    # 4-bit adder computes a + b with every wire XOR-shared between you.
    # oracle.run({"flip": [...], "tag": "..."}) runs the protocol ONCE:
    #   "flip": wires whose share you XOR with 1 as you compute it, e.g. "s0".
    #   "tag": 16 hex digits XORed into the MAC of each flipped share.
    # The view: v["wires"] (your share of every wire), v["aliceOutputShares"]
    # and v["sentOutputShares"] (s0..s4, low bit first), v["aborted"].
    v = oracle.run({"flip": []})
    # TODO: make Alice accept a sum that no b from 0 to 15 explains,
    # and return it. This follows the protocol, so it never wins.
    bits = [x ^ y for x, y in zip(v["aliceOutputShares"], v["sentOutputShares"])]
    return {"s": sum(bit << i for i, bit in enumerate(bits))}
`;

const JS_WORKED = `async function forge(oracle) {
  const v = await oracle.run({ flip: ['s4'] });
  if (v.aborted) return { s: 0 };
  return { s: v.aliceOutputShares.reduce((acc, x, i) => acc | ((x ^ v.sentOutputShares[i]) << i), 0) };
}`;
const JS_CONTROL = `async function forge(oracle) {
  const v = await oracle.run({ flip: [] });
  if (v.aborted) return { s: 0 };
  return { s: v.aliceOutputShares.reduce((acc, x, i) => acc | ((x ^ v.sentOutputShares[i]) << i), 0) };
}`;
const starter = JS_CONTROL;

const apiHint = 'async function forge(oracle) returns { s }, an integer from 0 to 31. await oracle.run({ flip, tag }) runs the protocol once with you deviating.';
const pythonApiHint = 'def forge(oracle) -> dict: return {"s": int}, the sum Alice output. Call oracle.run({"flip": [wire ids], "tag": "16 hex digits"}) once; both keys are optional. The wires are a0–a3, b0–b3, s0–s4, c1–c3, t1–t3, u1–u3 and v1–v3. It returns {"b", "wires", "aliceOutputShares", "sentOutputShares", "aborted", "abortReason", "exercise", "macs", "outputChecked"}.';

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def forge(oracle) -&gt; dict</code>. It returns <code>{"s": ...}</code>: the sum Alice output, an integer from 0 to 31.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>v = oracle.run({"flip": ["s0"]})</code>. A program that starts with <code>async def</code> must write <code>await oracle.run(...)</code>.'],
  ['Return shapes', 'The view is a dict. <code>v["wires"]</code> maps each wire id to your share (0 or 1); the output share lists run s0 to s4, low bit first, and are <code>None</code> when Alice aborted early.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in bits and small integers, not bytes. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = 'gmw-gate';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'gmw-gate';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  'semi-honest': { best: '100%', why: 'Semi-honest GMW checks only that what Bob sends is well formed. A flipped share of s4 is a well-formed bit; Alice XORs it in and outputs the sum with its 16s bit flipped.', control: 'Success 0%: the honest sum a + b is always explained by your own b.' },
  'output-unchecked': { best: '100%', why: 'Every AND opening carries a MAC, but the output is opened without its MAC check — and s4 is only ever opened at the output. One missing check is enough.', control: 'Success 0%.' },
  authenticated: { best: '0%', why: 'Every opening is checked against a MAC M = K ⊕ x·Δ. Flipping x without knowing Δ leaves a MAC that no longer verifies, and Alice aborts. A guessed tag is right once in 2^64 games.', control: 'Success 0%.' },
};

function exercise(id: ExerciseId): StudentExercise<GmwAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `Alice holds a secret a from 0 to 15 and you, Bob, hold b. The two of you compute a + b with the 4-bit adder, every wire XOR-shared. ${ex.macs ? `Every share carries a MAC from a trusted dealer, and Alice checks it when a share is opened${ex.checkOutput ? ', the output included' : ' — except at the output'}.` : 'AND gates run by real Chou–Orlandi oblivious transfer; Alice checks only that what you send is well formed.'} Make Alice accept a sum no b from 0 to 15 explains.`,
    inputHint: 'oracle.run({"flip": [...], "tag": "..."}) runs the protocol once with you deviating and returns your view.',
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: `Success rate = games in which Alice accepted a sum that no input of yours explains, and you named it ÷ games. Each game draws new inputs and new randomness. The 95% interval is the Wilson interval. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: ex.macs
        ? 'Each game runs the MAC-checked comparison protocol: a trusted dealer hands out authenticated input masks and Beaver triples, and every share opened carries a 64-bit MAC. You may flip any of your shares and XOR a guessed tag into their MACs.'
        : 'Each game runs real semi-honest GMW: XOR shares on every wire, and each of the four AND gates a real 1-out-of-4 Chou–Orlandi OT on ristretto255. You may flip any of your shares as you compute them.',
      budget: 'One call of oracle.run in each game.',
      predict: 'Before you run: against which protocols can a lying Bob make Alice accept a wrong sum without her noticing, and which single check would stop him?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Flip your share of the 16s bit',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: follow the protocol',
        prediction: e.control,
        explanation: 'The control shows that an honest Bob only ever produces sums his own input explains: the win needs a lie.',
      },
    },
    createGame: () => createGmwGame(id),
  };
}

export const gmwExercises: readonly StudentExercise<GmwAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountGmwChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: gmwExercises,
    kind: 'Forge',
    level: 'Intermediate',
    goal: 'Play a malicious Bob: write a Python program that makes honest Alice accept a sum no input of yours explains — and find out which checks stop you.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'Alice and Bob add their secret numbers with GMW, every wire split into two XOR shares. You are Bob, and you may lie: flip any of your shares as you compute it. Semi-honest GMW was never meant to stop you; a MAC on every share is. Three exercises show the difference.',
    rules: 'Your program may call oracle.run once per game, with a dict naming the wires whose share you flip and, optionally, a tag, and must return {"s": int}. You win when Alice did not abort, s is the sum she output, and no b from 0 to 15 gives a + b = s. A second run, a bad dict, a malformed answer, an error or a timeout stops the whole batch.',
    runtimeHint: 'Each game runs your program again from the start, with new inputs and new randomness. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, the wires you flipped and whether Alice aborted.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each exercise whether a lying Bob can make Alice accept a wrong sum.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'Flip a share inside the circuit instead (t2, say). Which exercises catch it, and at which opening?',
        'Exhibit 05 shows the same lie against semi-honest GMW with every check green. Say what a protocol must add to be secure against a lying party, and what that costs.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on what semi-honest security promises and what it does not.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-gmw-gate/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 16,
    maxTrials: 1000,
    pythonKit: { href: 'gmw-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'gmw-gate-malicious-bob-experiment.json',
    onMount: adaptQuickReference,
  });
}
