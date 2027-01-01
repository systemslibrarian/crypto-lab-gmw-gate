/**
 * Boolean circuits over XOR, AND and NOT, with 4-bit inputs a (Alice) and b (Bob),
 * least significant bit first: wire a0 is a's 1s bit, a3 its 8s bit.
 *
 *  - gt4 — Yao's millionaires: is a > b? One AND per bit, from the low bit up:
 *          c1 = a0 ⊕ (a0 ∧ b0),  c(i+1) = ai ⊕ ((ai ⊕ ci) ∧ (bi ⊕ ci)).  If ai = bi the
 *          carry passes through; if they differ, ai decides. Output c4.
 *  - add4 — ripple-carry adder, one AND per bit: c(i+1) = ci ⊕ ((ai ⊕ ci) ∧ (bi ⊕ ci)),
 *          si = ai ⊕ bi ⊕ ci, and s4 is the last carry. Outputs s0..s4 (a 5-bit sum).
 *  - eq4 — equality as a tree: ni = NOT(ai ⊕ bi), eq = (n0 ∧ n1) ∧ (n2 ∧ n3).
 *
 * src/gmw/gmw.test.ts checks all three against plain integer arithmetic on all 256
 * input pairs with an evaluator written separately from this file's.
 */
export type Op = 'IN' | 'XOR' | 'AND' | 'NOT';
export type PartyId = 'A' | 'B';

export interface Gate {
  readonly id: string;
  readonly op: Op;
  readonly in: readonly string[];
  /** For IN gates: whose input, and which bit. */
  readonly owner?: PartyId;
  readonly bit?: number;
}

export interface Circuit {
  readonly id: CircuitId;
  readonly name: string;
  readonly question: string;
  readonly gates: readonly Gate[];
  readonly outputs: readonly string[];
}

export type CircuitId = 'gt4' | 'add4' | 'eq4';

const inputs = (): Gate[] => [
  ...[0, 1, 2, 3].map((i): Gate => ({ id: `a${i}`, op: 'IN', in: [], owner: 'A', bit: i })),
  ...[0, 1, 2, 3].map((i): Gate => ({ id: `b${i}`, op: 'IN', in: [], owner: 'B', bit: i })),
];
const g = (id: string, op: Op, ...ins: string[]): Gate => ({ id, op, in: ins });

function gt4(): Circuit {
  const gates = inputs();
  gates.push(g('v0', 'AND', 'a0', 'b0'), g('c1', 'XOR', 'a0', 'v0'));
  for (let i = 1; i <= 3; i++) {
    gates.push(
      g(`t${i}`, 'XOR', `a${i}`, `c${i}`),
      g(`u${i}`, 'XOR', `b${i}`, `c${i}`),
      g(`v${i}`, 'AND', `t${i}`, `u${i}`),
      g(`c${i + 1}`, 'XOR', `a${i}`, `v${i}`),
    );
  }
  return { id: 'gt4', name: 'Millionaires: is a > b?', question: 'is Alice’s a greater than Bob’s b', gates, outputs: ['c4'] };
}

function add4(): Circuit {
  const gates = inputs();
  gates.push(g('s0', 'XOR', 'a0', 'b0'), g('c1', 'AND', 'a0', 'b0'));
  for (let i = 1; i <= 3; i++) {
    const carry = i === 3 ? 's4' : `c${i + 1}`;
    gates.push(
      g(`t${i}`, 'XOR', `a${i}`, `c${i}`),
      g(`u${i}`, 'XOR', `b${i}`, `c${i}`),
      g(`s${i}`, 'XOR', `a${i}`, `u${i}`),
      g(`v${i}`, 'AND', `t${i}`, `u${i}`),
      g(carry, 'XOR', `c${i}`, `v${i}`),
    );
  }
  return { id: 'add4', name: '4-bit adder: a + b', question: 'a + b, a 5-bit sum', gates, outputs: ['s0', 's1', 's2', 's3', 's4'] };
}

function eq4(): Circuit {
  const gates = inputs();
  for (let i = 0; i <= 3; i++) gates.push(g(`x${i}`, 'XOR', `a${i}`, `b${i}`), g(`n${i}`, 'NOT', `x${i}`));
  gates.push(g('m01', 'AND', 'n0', 'n1'), g('m23', 'AND', 'n2', 'n3'), g('eq', 'AND', 'm01', 'm23'));
  return { id: 'eq4', name: 'Equality: is a = b?', question: 'is a equal to b', gates, outputs: ['eq'] };
}

export const CIRCUITS: Readonly<Record<CircuitId, Circuit>> = { gt4: gt4(), add4: add4(), eq4: eq4() };
export const CIRCUIT_IDS: readonly CircuitId[] = ['gt4', 'add4', 'eq4'];

export const bitOf = (x: number, i: number): number => (x >> i) & 1;
export const fromBits = (bits: readonly number[]): number => bits.reduce((acc, b, i) => acc | (b << i), 0);

/** Plain evaluation, in the clear: every wire's value. */
export function evaluatePlain(c: Circuit, a: number, b: number): Map<string, number> {
  const v = new Map<string, number>();
  for (const gate of c.gates) {
    const [p, q] = gate.in.map((w) => v.get(w)!);
    switch (gate.op) {
      case 'IN': v.set(gate.id, bitOf(gate.owner === 'A' ? a : b, gate.bit!)); break;
      case 'XOR': v.set(gate.id, p ^ q); break;
      case 'AND': v.set(gate.id, p & q); break;
      case 'NOT': v.set(gate.id, p ^ 1); break;
    }
  }
  return v;
}

export const plainOutput = (c: Circuit, a: number, b: number): number => {
  const v = evaluatePlain(c, a, b);
  return fromBits(c.outputs.map((w) => v.get(w)!));
};

/** AND depth of every wire: the number of AND gates on the longest path from an input. */
export function andLayers(c: Circuit): Map<string, number> {
  const d = new Map<string, number>();
  for (const gate of c.gates) {
    const base = Math.max(0, ...gate.in.map((w) => d.get(w)!));
    d.set(gate.id, base + (gate.op === 'AND' ? 1 : 0));
  }
  return d;
}

export const andCount = (c: Circuit): number => c.gates.filter((x) => x.op === 'AND').length;
export const andDepth = (c: Circuit): number => Math.max(0, ...andLayers(c).values());

/** A 4-bit input as typed by the reader: a whole number 0–15, else null. */
export function parseNibble(text: string): number | null {
  const t = text.trim();
  if (!/^\d{1,2}$/.test(t)) return null;
  const v = Number(t);
  return v <= 15 ? v : null;
}
