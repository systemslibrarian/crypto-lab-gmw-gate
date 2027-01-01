import { createHash } from 'node:crypto';
import { ristretto255 } from '@noble/curves/ed25519.js';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file re-evaluates every circuit
 * from its published gate list with its own evaluator, recomputes every Chou–Orlandi
 * point and key (group arithmetic from @noble/curves driven by this file, SHA-256 from
 * node:crypto over the encoding written out here), recomputes AND depth from the gate
 * list to check the round counts, and recombines the output shares of the
 * negative-claim fixture itself.
 */
type Gate = { id: string; op: 'IN' | 'XOR' | 'AND' | 'NOT'; in: string[]; owner?: 'A' | 'B'; bit?: number };
const P = ristretto255.Point;
const L = P.Fn.ORDER;
const modL = (k: bigint): bigint => ((k % L) + L) % L;
const mul = (pt: InstanceType<typeof P>, k: bigint) => (modL(k) === 0n ? P.ZERO : pt.multiply(modL(k)));
const hexOf = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const otKey = (session: number, index: number, S: string, R: string, Pt: string): string =>
  createHash('sha256').update(Buffer.concat([Buffer.from('crypto-lab-gmw-gate/OT/v1', 'ascii'), Buffer.from([0, session, index >> 8, index & 255]), Buffer.from(S, 'hex'), Buffer.from(R, 'hex'), Buffer.from(Pt, 'hex')])).digest('hex');
const pad = (keyHex: string): number => parseInt(keyHex.slice(0, 2), 16) & 1;

/** This file's own circuit evaluator. */
function evaluate(gates: Gate[], a: number, b: number): Map<string, number> {
  const v = new Map<string, number>();
  for (const g of gates) {
    const x = g.in.map((w) => v.get(w)!);
    v.set(g.id, g.op === 'IN' ? ((g.owner === 'A' ? a : b) >> g.bit!) & 1 : g.op === 'XOR' ? x[0] ^ x[1] : g.op === 'AND' ? x[0] & x[1] : x[0] ^ 1);
  }
  return v;
}
function depthOf(gates: Gate[]): number {
  const d = new Map<string, number>();
  let max = 0;
  for (const g of gates) {
    const here = Math.max(0, ...g.in.map((w) => d.get(w)!)) + (g.op === 'AND' ? 1 : 0);
    d.set(g.id, here);
    max = Math.max(max, here);
  }
  return max;
}
const SPEC: Record<string, (a: number, b: number) => number> = { gt4: (a, b) => Number(a > b), add4: (a, b) => a + b, eq4: (a, b) => Number(a === b) };

async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}

test.describe('displayed claims', () => {
  test('shares on every wire: each circuit re-evaluated from its published gates; every wire’s shares XOR to it, and the outputs are the arithmetic answer', async ({ page }) => {
    await boot(page, 'dark');
    type Data = { circuit: string; gates: Gate[]; outputs: string[]; a: number; b: number; wires: { id: string; alice: number; bob: number }[]; aliceOutput: number; bobOutput: number };
    const check = async (circuit: string, a: number, b: number): Promise<void> => {
      await expect.poll(async () => { const d = await raw<Data>(page, 'wr-raw'); return `${d.circuit} ${d.a} ${d.b}`; }).toBe(`${circuit} ${a} ${b}`);
      await expect(page.locator('#wr-out .verdict[data-verdict="recombine"]')).toBeVisible();
      const d = await raw<Data>(page, 'wr-raw');
      const plain = evaluate(d.gates, a, b);
      expect(d.wires.map((w) => w.id)).toEqual(d.gates.map((g) => g.id));
      for (const w of d.wires) expect(w.alice ^ w.bob, w.id).toBe(plain.get(w.id));
      const out = d.outputs.reduce((acc, w, i) => acc | (plain.get(w)! << i), 0);
      expect(out).toBe(SPEC[circuit](a, b));
      expect(d.aliceOutput).toBe(out);
      expect(d.bobOutput).toBe(out);
      // Shares are not the values: somewhere Alice's column disagrees with the clear value.
      expect(d.wires.some((w) => w.alice !== plain.get(w.id))).toBe(true);
      await expect(page.locator('#wr-table tbody tr')).toHaveCount(d.gates.length);
    };
    await check('gt4', 11, 6);
    for (const [circuit, a, b] of [['add4', 9, 5], ['eq4', 7, 7], ['eq4', 7, 3], ['gt4', 3, 12]] as const) {
      await page.locator('#wr-circuit').selectOption(circuit);
      await page.locator('#wr-a').fill(String(a));
      await page.locator('#wr-b').fill(String(b));
      await page.locator('#wr-run').click();
      await check(circuit, a, b);
    }
    // Stepping hides the rows of later AND layers.
    await page.locator('#wr-prev').click();
    await expect(page.locator('#wr-table tbody tr[data-layer="4"]')).toHaveCount(0);
    await expect(page.locator('#wr-progress')).toContainText('up to 3 of 4');
    // Retirement: a real change retires the shares and says so; re-selecting the same value does not.
    await page.locator('#wr-circuit').selectOption('gt4');
    await expect(page.locator('#wr-out .verdict')).toHaveCount(1);
    await page.locator('#wr-b').fill('13');
    await expect(page.locator('#wr-out .verdict')).toHaveCount(0);
    await expect(page.locator('#wr-out .evidence-retired')).toContainText('you changed them');
    await page.locator('#wr-b').fill('x');
    await page.locator('#wr-run').click();
    await expect(page.locator('#wr-out .verdict[data-verdict="refused-input"]')).toBeVisible();
  });

  test('an AND gate by OT: every point, key, pad and ciphertext recomputed outside the page; Bob’s key is k_c alone; the same R fits every choice', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /An AND gate by oblivious transfer/);
    type Data = { xA: number; yA: number; xB: number; yB: number; s: number; y: string; S: string; choice: number; x: string; R: string; table: number[]; points: string[]; keys: string[]; pads: number[]; ciphertexts: number[]; receiverKey: string; zA: number; zB: number; lemma: { c: number; x: string; sameR: boolean }[] };
    for (const [xA, yA, xB, yB] of [[1, 0, 0, 1], [1, 1, 1, 1], [0, 0, 0, 0], [0, 1, 1, 0]]) {
      for (const [id, v] of [['an-xa', xA], ['an-ya', yA], ['an-xb', xB], ['an-yb', yB]] as const) await page.locator(`#${id}`).selectOption(String(v));
      await page.locator('#an-run').click();
      await expect.poll(async () => { const d = await raw<Data>(page, 'an-raw'); return [d.xA, d.yA, d.xB, d.yB].join(''); }).toBe(`${xA}${yA}${xB}${yB}`);
      const d = await raw<Data>(page, 'an-raw');
      const y = BigInt(`0x${d.y}`), x = BigInt(`0x${d.x}`);
      const S = mul(P.BASE, y);
      expect(hexOf(S.toBytes())).toBe(d.S);
      expect(d.choice).toBe(2 * xB + yB);
      const R = mul(S, BigInt(d.choice)).add(mul(P.BASE, x));
      expect(hexOf(R.toBytes())).toBe(d.R);
      expect(d.table).toEqual([0, 1, 2, 3].map((j) => d.s ^ ((xA ^ (j >> 1)) & (yA ^ (j & 1)))));
      const T = mul(S, y);
      const keys = [0, 1, 2, 3].map((j) => {
        const Pt = hexOf(mul(R, y).subtract(mul(T, BigInt(j))).toBytes());
        expect(Pt).toBe(d.points[j]);
        return otKey(1, 0, d.S, d.R, Pt);
      });
      expect(d.keys).toEqual(keys);
      expect(d.pads).toEqual(keys.map(pad));
      expect(d.ciphertexts).toEqual(d.table.map((t, j) => t ^ pad(keys[j])));
      const kR = otKey(1, 0, d.S, d.R, hexOf(mul(S, x).toBytes()));
      expect(d.receiverKey).toBe(kR);
      expect(keys.map((k) => k === kR)).toEqual([0, 1, 2, 3].map((j) => j === d.choice));
      expect(d.zB).toBe(d.ciphertexts[d.choice] ^ pad(kR));
      expect(d.zA ^ d.zB).toBe((xA ^ xB) & (yA ^ yB));
      for (const l of d.lemma) expect(hexOf(mul(S, BigInt(l.c)).add(mul(P.BASE, BigInt(`0x${l.x}`))).toBytes()), `c′ = ${l.c}`).toBe(d.R);
      await expect(page.locator('#an-out .verdict[data-verdict="product"]')).toBeVisible();
      await expect(page.locator('#an-out .verdict[data-verdict="choice-hidden"]')).toBeVisible();
      await expect(page.locator(`#an-table tr[data-entry="${d.choice}"]`)).toContainText('yes');
    }
  });

  test('Beaver triples: every count matches 2d + 2 flows and one OT per AND, against 3 + (d + 2) flows and two OTs, with d recomputed from the gates', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Beaver triples, side by side/);
    type Row = { circuit: string; mode: 'ot' | 'beaver'; ands: number; depth: number; otsOffline: number; otsOnline: number; otN: number; flowsOffline: number; flowsOnline: number; output: number; gates: Gate[] };
    type Data = { a: number; b: number; rows: Row[]; triple: { uA: number; uB: number; vA: number; vB: number; wA: number; wB: number; d: number; e: number; zA: number; zB: number; x: number; yv: number } };
    for (const [a, b] of [[9, 5], [15, 0]]) {
      await page.locator('#bv-a').fill(String(a));
      await page.locator('#bv-b').fill(String(b));
      await page.locator('#bv-run').click();
      await expect.poll(async () => { const d = await raw<Data>(page, 'bv-raw'); return `${d.a} ${d.b}`; }).toBe(`${a} ${b}`);
      const d = await raw<Data>(page, 'bv-raw');
      expect(d.rows).toHaveLength(6);
      for (const r of d.rows) {
        const depth = depthOf(r.gates), ands = r.gates.filter((g) => g.op === 'AND').length;
        expect([r.depth, r.ands], r.circuit).toEqual([depth, ands]);
        if (r.mode === 'ot') expect([r.flowsOffline, r.flowsOnline, r.otsOffline, r.otsOnline, r.otN], `${r.circuit} OT`).toEqual([0, 2 * depth + 2, 0, ands, 4]);
        else expect([r.flowsOffline, r.flowsOnline, r.otsOffline, r.otsOnline, r.otN], `${r.circuit} Beaver`).toEqual([3, depth + 2, 2 * ands, 0, 2]);
        expect(r.output).toBe(SPEC[r.circuit](a, b));
        await expect(page.locator(`#bv-table tr[data-circuit="${r.circuit}"][data-mode="${r.mode}"] [data-field="flows-online"]`)).toHaveText(String(r.flowsOnline));
      }
      const t = d.triple;
      expect(t.wA ^ t.wB).toBe((t.uA ^ t.uB) & (t.vA ^ t.vB));
      expect(t.d).toBe(t.x ^ t.uA ^ t.uB);
      expect(t.e).toBe(t.yv ^ t.vA ^ t.vB);
      expect(t.zA ^ t.zB).toBe(t.x & t.yv);
      await expect(page.locator('#bv-out .verdict[data-verdict="both-agree"]')).toBeVisible();
    }
  });

  test('what each party sees: the same-output inputs counted independently; Alice’s view identical for all eleven, Bob’s identical in all he can open', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /What each party sees/);
    type Data = { circuit: string; viewer: 'A' | 'B'; a: number; b: number; gates: Gate[]; outputs: string[]; rows: { alt: number; sameOutput: boolean; identical: boolean | null; differing: number; unopenedDiffs: number; messages: number }[]; view: { to: string; kind: string }[] };
    const out = (d: Data, a: number, b: number): number => { const v = evaluate(d.gates, a, b); return d.outputs.reduce((acc, w, i) => acc | (v.get(w)! << i), 0); };
    await expect(page.locator('#vw-out .verdict[data-verdict="view-identical"]')).toBeVisible();
    let d = await raw<Data>(page, 'vw-raw');
    expect([d.circuit, d.viewer, d.a, d.b]).toEqual(['gt4', 'A', 11, 6]);
    const want = out(d, 11, 6);
    const same = [...Array(16).keys()].filter((b2) => out(d, 11, b2) === want);
    expect(same).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    expect(d.rows.filter((r) => r.sameOutput).map((r) => r.alt)).toEqual(same);
    for (const r of d.rows.filter((x) => x.sameOutput)) expect([r.identical, r.differing], `b′ = ${r.alt}`).toEqual([true, 0]);
    expect(d.view.every((m) => m.to === 'A')).toBe(true);
    // Alice receives: the circuit hash, 4 input shares, one R per AND gate, the output share.
    expect(d.view.map((m) => m.kind)).toEqual(['circuit-hash', 'input-share', 'input-share', 'input-share', 'input-share', 'ot-choose', 'ot-choose', 'ot-choose', 'ot-choose', 'output-share']);
    await page.locator('#vw-viewer').selectOption('B');
    await page.locator('#vw-run').click();
    await expect(page.locator('#vw-out .verdict[data-verdict="view-identical-computational"]')).toBeVisible();
    d = await raw<Data>(page, 'vw-raw');
    const sameA = [...Array(16).keys()].filter((a2) => out(d, a2, 6) === want);
    expect(sameA).toEqual([7, 8, 9, 10, 11, 12, 13, 14, 15]);
    expect(d.rows.filter((r) => r.sameOutput).map((r) => r.alt)).toEqual(sameA);
    for (const r of d.rows.filter((x) => x.sameOutput)) expect(r.differing, `a′ = ${r.alt}`).toBe(r.unopenedDiffs);
    expect(d.rows.find((r) => r.alt === 11)!.identical).toBe(true);
  });

  test('the negative claim: Bob flips his share of s4, every check Alice makes passes, and the output shares recombine to 30 for 9 + 5', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /A party that lies/);
    await expect(page.locator('#li-protocol')).toHaveValue('gmw');
    await expect(page.locator('#li-deviation')).toHaveValue('s4');
    await page.locator('#li-run').click();
    const out = page.locator('#li-out');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-output-wrong"]')).toBeVisible();
    // 2. Every check is enforced and green.
    const keys = await out.locator('#li-checks [data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
    expect(keys).toEqual(['circuit:true', 'input-shares:true', 'ot-points:true', 'ot-once:true', 'output-shares:true']);
    await expect(out.locator('#li-checks [data-enforced="false"]')).toHaveCount(0);
    await expect(out.locator('#li-checks .check-fail')).toHaveCount(0);
    // The wrong answer, recomputed from the shares that crossed the wire.
    type Data = { a: number; b: number; aliceOutput: number; messages: { from: string; kind: string; gate: string; data: string }[] };
    const d = await raw<Data>(page, 'li-raw');
    const outs = (from: string) => d.messages.filter((m) => m.kind === 'output-share' && m.from === from);
    expect(outs('A').map((m) => m.gate)).toEqual(['s0', 's1', 's2', 's3', 's4']);
    const s = outs('A').reduce((acc, m, i) => acc | ((Number(m.data) ^ Number(outs('B')[i].data)) << i), 0);
    expect(s).toBe(30);
    expect(d.aliceOutput).toBe(30);
    expect(d.a + d.b).toBe(14);
    expect(s - d.a < 0 || s - d.a > 15).toBe(true);
    await expect(out.locator('[data-field="alice-output"]')).toHaveText('30');
    // 3. The limitation is stated, visibly.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('GMW as built here is secure against semi-honest parties only.');
    await expect(claim).toContainText('nothing in semi-honest GMW can notice');
    // Retirement, and the no-op guard.
    await page.locator('#li-deviation').selectOption('s4');
    await expect(out.locator('.negative-claim')).toBeVisible();
    await page.locator('#li-protocol').selectOption('mac');
    await expect(out.locator('.verdict')).toHaveCount(0);
    await expect(out.locator('.evidence-retired')).toContainText('you changed them');
    // The same lie against MACs: Alice aborts, naming the wire; no negative-claim box.
    await page.locator('#li-run').click();
    await expect(out.locator('.verdict[data-verdict="aborted"]')).toContainText('s4 failed its MAC check');
    await expect(out.locator('.negative-claim')).toHaveCount(0);
    await expect(out.locator('#li-checks [data-ok="false"]')).toHaveCount(1);
  });

  // ── Review 2027-01-01 ──────────────────────────────────────────────────────
  test('review G1: the views exhibit says a rerun is a coupled witness, not the proof, and labels every input compatible or ruled out, as this file computes', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /What each party sees/);
    const scope = page.locator('#vw-scope');
    await expect(scope).toBeVisible();
    await expect(scope).toContainText('A witness, not the proof.');
    await expect(scope).toContainText('one coupled example execution');
    await expect(scope).toContainText('about distributions over all the coins');
    await expect(scope).toContainText('indistinguishable to him only if computational Diffie–Hellman is hard');
    await expect(page.locator('#panel-views .panel-intro')).not.toContainText('the way a proof does it');
    type Data = { viewer: 'A' | 'B'; a: number; b: number; gates: Gate[]; outputs: string[] };
    const out = (d: Data, a: number, b: number): number => { const v = evaluate(d.gates, a, b); return d.outputs.reduce((acc, w, i) => acc | (v.get(w)! << i), 0); };
    for (const viewer of ['A', 'B'] as const) {
      if (viewer === 'B') { await page.locator('#vw-viewer').selectOption('B'); await page.locator('#vw-run').click(); }
      await expect.poll(async () => (await raw<Data>(page, 'vw-raw')).viewer).toBe(viewer);
      const d = await raw<Data>(page, 'vw-raw');
      const want = out(d, d.a, d.b);
      for (let alt = 0; alt < 16; alt++) {
        const compatible = (viewer === 'A' ? out(d, d.a, alt) : out(d, alt, d.b)) === want;
        const row = page.locator(`#vw-table tr[data-alt="${alt}"]`);
        await expect(row.locator('[data-status]'), `${viewer} ${alt}`).toHaveAttribute('data-status', compatible ? 'compatible' : 'ruled-out');
        await expect(row.locator('[data-status]')).toHaveText(compatible ? '◆ Output-compatible: coupled rerun' : '○ Ruled out by the output');
        if (!compatible) await expect(row).toHaveClass(/row-ruled-out/);
      }
    }
  });

  test('review G2: flow and round are defined beside the cost table; the MAC comparison is marked as dealer-based with a 2⁻⁶⁴ authentication error, not a full actively secure protocol', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Beaver triples/);
    const terms = page.locator('#bv-terms');
    await expect(terms).toBeVisible();
    await expect(terms).toContainText('every message that can be sent at once, in one direction or both');
    await expect(terms).toContainText('A Beaver opening, where both parties send their d and e at the same time, is one flow');
    await expect(terms).toContainText('a round trip (two flows)');
    await expect(terms).toContainText('one simultaneous exchange (one flow)');
    // The definition matches the transcript: a Beaver opening's two messages share a flow (this file's own check of the raw counts).
    type Data = { rows: { circuit: string; mode: string; depth: number; flowsOnline: number }[] };
    const d = await raw<Data>(page, 'bv-raw');
    for (const r of d.rows.filter((x) => x.mode === 'beaver')) expect(r.flowsOnline).toBe(r.depth + 2);
    await openTab(page, /A party that lies/);
    const mac = page.locator('#li-mac-scope');
    await expect(mac).toBeVisible();
    await expect(mac).toContainText('not a full actively secure protocol');
    await expect(mac).toContainText('trusted dealer');
    await expect(mac).toContainText('finite authentication error');
    await expect(mac).toContainText('2⁻⁶⁴');
    await expect(page.locator('#li-protocol option[value="mac"]')).toHaveText('Comparison, not a full actively secure protocol: MAC on every share, trusted dealer');
    await expect(page.locator('#panel-lies')).not.toContainText('that Bob cannot forge');
  });

  test('review G3: a one-XOR, one-AND worked example comes before the full table, re-derived from the published shares; plain and protocol evidence are labelled apart', async ({ page }) => {
    await boot(page, 'dark');
    type Data = { gates: Gate[]; a: number; b: number; wires: { id: string; alice: number; bob: number }[] };
    for (const circuit of ['gt4', 'add4', 'eq4']) {
      if (circuit !== 'gt4') { await page.locator('#wr-circuit').selectOption(circuit); await page.locator('#wr-run').click(); }
      await expect(page.locator('#wr-out .verdict[data-verdict="recombine"]')).toBeVisible();
      const d = await raw<Data>(page, 'wr-raw');
      const plain = evaluate(d.gates, d.a, d.b);
      const share = new Map(d.wires.map((w) => [w.id, w]));
      for (const op of ['XOR', 'AND'] as const) {
        const g = d.gates.find((x) => x.op === op)!;
        const p = page.locator(`#wr-worked [data-worked="${op.toLowerCase()}"]`);
        await expect(p).toHaveAttribute('data-wire', g.id);
        await expect(p).toHaveAttribute('data-ok', 'true');
        const [i0, i1] = g.in;
        const w = share.get(g.id)!;
        expect(w.alice ^ w.bob).toBe(plain.get(g.id));
        await expect(p).toContainText(`Recombined: ${w.alice} ⊕ ${w.bob} = ${w.alice ^ w.bob}`);
        if (op === 'XOR') {
          expect(w.alice).toBe(share.get(i0)!.alice ^ share.get(i1)!.alice);
          await expect(p).toContainText(`${share.get(i0)!.alice} ⊕ ${share.get(i1)!.alice} = ${w.alice}; Bob his, ${share.get(i0)!.bob} ⊕ ${share.get(i1)!.bob} = ${w.bob}`);
          await expect(p).toContainText(`in the clear ${plain.get(i0)} ⊕ ${plain.get(i1)} = ${plain.get(g.id)} ✓`);
        } else {
          await expect(p).toContainText(`in the clear ${plain.get(i0)} ∧ ${plain.get(i1)} = ${plain.get(g.id)} ✓`);
        }
      }
      const before = await page.evaluate(() => {
        const a = document.getElementById('wr-worked'), b = document.getElementById('wr-table');
        return !!a && !!b && (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
      });
      expect(before).toBe(true);
    }
    await expect(page.locator('#wr-evidence')).toContainText('Plain evaluation: each circuit equals integer arithmetic on all 256 input pairs.');
    await expect(page.locator('#wr-evidence')).toContainText('a sample of 48 input pairs per circuit');
  });
});
