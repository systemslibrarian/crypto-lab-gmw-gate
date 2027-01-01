/**
 * The worked program and the control, written once in TypeScript so the unit tests and
 * the shared fixtures run exactly what python/solutions/*.py do.
 */
type View = { aborted: boolean; aliceOutputShares: number[] | null; sentOutputShares: number[] | null };
type Oracle = { run(dev: unknown): Promise<unknown> };

const aliceSum = (v: View): number => v.aliceOutputShares!.reduce((acc, x, i) => acc | ((x ^ v.sentOutputShares![i]) << i), 0);

/** Flip your share of s4, the sum's 16s bit; report what Alice output. */
export async function worked(oracle: Oracle): Promise<{ s: number }> {
  const v = (await oracle.run({ flip: ['s4'] })) as View;
  if (v.aborted) return { s: 0 };
  return { s: aliceSum(v) };
}

/** Control: follow the protocol; report what Alice output. */
export async function control(oracle: Oracle): Promise<{ s: number }> {
  const v = (await oracle.run({ flip: [] })) as View;
  if (v.aborted) return { s: 0 };
  return { s: aliceSum(v) };
}
