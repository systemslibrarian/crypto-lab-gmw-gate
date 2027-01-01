#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'the OT receiver ignores its choice: R = 0·S + x·B',
    file: 'src/ot/chouOrlandi.ts',
    anchor: '  return { x, R: encode(mul(Sp, BigInt(c)).add(mulBase(x))) };',
    replace: '  return { x, R: encode(mul(Sp, BigInt(0)).add(mulBase(x))) };',
    owner: CLAIM('an AND gate by OT: every point, key, pad and ciphertext'),
  },
  {
    id: 'M02', what: 'the OT sender hashes y·R + j·T instead of y·R − j·T',
    file: 'src/ot/chouOrlandi.ts',
    anchor: '    const P = encode(yR.subtract(mul(setup.T, BigInt(j))));',
    replace: '    const P = encode(yR.add(mul(setup.T, BigInt(j))));',
    owner: UNIT('1-out-of-4 and 1-out-of-2: the receiver’s key is k_c'),
  },
  {
    id: 'M03', what: 'the AND table drops Alice’s share of the second input',
    file: 'src/gmw/protocol.ts',
    anchor: '      const table = [0, 1, 2, 3].map((j) => s ^ ((xA ^ (j >> 1)) & (yA ^ (j & 1))));',
    replace: '      const table = [0, 1, 2, 3].map((j) => s ^ ((xA ^ (j >> 1)) & (j & 1)));',
    owner: CLAIM('shares on every wire: each circuit re-evaluated'),
  },
  {
    id: 'M04', what: 'NOT flipped by both parties (so by neither, in effect)',
    file: 'src/gmw/protocol.ts',
    anchor: '          B.set(gate.id, B.get(p), B.at(p));',
    replace: '          B.set(gate.id, B.get(p) ^ 1, B.at(p));',
    owner: CLAIM('shares on every wire: each circuit re-evaluated'),
  },
  {
    id: 'M05', what: 'Bob’s XOR gates skip his share of the second input',
    file: 'src/gmw/protocol.ts',
    anchor: '          for (const P of [A, B]) P.set(gate.id, P.get(p) ^ P.get(q), Math.max(P.at(p), P.at(q)));',
    replace: '          for (const P of [A, B]) P.set(gate.id, P === B ? P.get(p) : P.get(p) ^ P.get(q), Math.max(P.at(p), P.at(q)));',
    owner: CLAIM('shares on every wire: each circuit re-evaluated'),
  },
  {
    id: 'M06', what: 'a Beaver triple loses Alice’s cross term: w ≠ u ∧ v',
    file: 'src/gmw/protocol.ts',
    anchor: 'wA: (uA & vA) ^ r1 ^ got2,',
    replace: 'wA: (uA & vA) ^ r1 ^ got2 ^ got2,',
    owner: UNIT('Beaver: every triple satisfies w = u ∧ v'),
  },
  {
    id: 'M07', what: 'Beaver’s public d ∧ e term left out (shown on the page)',
    file: 'src/gmw/protocol.ts',
    anchor: '      A.set(gate.id, t.wA ^ (d & t.vA) ^ (e & t.uA) ^ (d & e),',
    replace: '      A.set(gate.id, t.wA ^ (d & t.vA) ^ (e & t.uA),',
    owner: CLAIM('Beaver triples: every count matches'),
  },
  {
    id: 'M08', what: 'the OT table counted in a flow without waiting for R: rounds miscounted',
    file: 'src/gmw/protocol.ts',
    anchor: "      const mT = send('online', 'A', 'ot-table', [mR.flow, A.at(p), A.at(q)], cts.join(''), gate.id);",
    replace: "      const mT = send('online', 'A', 'ot-table', [A.at(p), A.at(q)], cts.join(''), gate.id);",
    owner: CLAIM('Beaver triples: every count matches'),
  },
  {
    id: 'M09', what: 'the view solver uses x + (c′ − c)·y: the reruns no longer hand Alice the same R',
    file: 'src/gmw/views.ts',
    anchor: '          return sameR(BigInt(`0x${o.x}`), y, o.choice, ctx!.choice!);',
    replace: '          return sameR(BigInt(`0x${o.x}`), y, ctx!.choice!, o.choice);',
    owner: CLAIM('what each party sees: the same-output inputs'),
  },
  {
    id: 'M10', what: 'point decoding accepts the identity element',
    file: 'src/ot/group.ts',
    anchor: "  if (p.is0()) throw new PointError('the identity element');",
    replace: "  if (p.is0() && bytes.length < 0) throw new PointError('the identity element');",
    owner: UNIT('FAIL-CLOSED A.2: every one of the 29 invalid encodings'),
  },
  {
    id: 'M11', what: 'the MAC check on Bob’s openings skipped',
    file: 'src/gmw/auth.ts',
    anchor: '      if (p.B.mac !== (p.A.key ^ (p.B.bit ? deltaA : 0n))) {',
    replace: "      if (p.B.mac !== (p.A.key ^ (p.B.bit ? deltaA : 0n)) && w === '') {",
    owner: CLAIM('the negative claim: Bob flips his share of s4'),
  },
  {
    id: 'M12', what: 'Bob decrypts his OT entry under the next OT’s key',
    file: 'src/gmw/protocol.ts',
    anchor: '      const kR = receiverKey(x, fromHexStr(setupMsg!.data), ch.R, SESSION.and, k);',
    replace: '      const kR = receiverKey(x, fromHexStr(setupMsg!.data), ch.R, SESSION.and, k + 1);',
    owner: CLAIM('shares on every wire: each circuit re-evaluated'),
  },
  {
    id: 'M13', what: 'an input’s owner keeps x instead of x ⊕ r',
    file: 'src/gmw/protocol.ts',
    anchor: '          owner.set(gate.id, bitOf(owner.input, gate.bit!) ^ r, 0);',
    replace: '          owner.set(gate.id, bitOf(owner.input, gate.bit!), 0);',
    owner: UNIT('input shares: every input share the owner sends is its mask'),
  },
  {
    id: 'M14', what: 'the adder’s carry takes a_i in place of c_i: not an adder any more',
    file: 'src/gmw/circuit.ts',
    anchor: '      g(carry, \'XOR\', `c${i}`, `v${i}`),',
    replace: '      g(carry, \'XOR\', `a${i}`, `v${i}`),',
    owner: UNIT('all three equal plain integer arithmetic on all 256 input pairs'),
  },
  {
    id: 'M15', what: 'exhibit 05 shows Alice’s output off by one (display)',
    file: 'src/ui/liesPanel.ts',
    anchor: "h('strong', { 'data-field': 'alice-output' }, aliceOutput === null ? 'none (she aborted)' : String(aliceOutput))",
    replace: "h('strong', { 'data-field': 'alice-output' }, aliceOutput === null ? 'none (she aborted)' : String(aliceOutput + 1))",
    owner: CLAIM('the negative claim: Bob flips his share of s4'),
  },
  {
    id: 'M16', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/liesPanel.ts',
    anchor: "      fixture ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What semi-honest GMW does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',\n",
    replace: '',
    owner: CLAIM('the negative claim: Bob flips his share of s4'),
  },
  {
    id: 'M17', what: 'a check inside the fixture not enforced: the OT points (§4.1d bite, assertion 2)',
    file: 'src/gmw/protocol.ts',
    anchor: "      checks.push({ key: 'ot-points', ok: true, enforced: true,",
    replace: "      checks.push({ key: 'ot-points', ok: true, enforced: false,",
    owner: CLAIM('the negative claim: Bob flips his share of s4'),
  },
  {
    id: 'M19', what: 'review G1: the status label ignores the output (even inputs called compatible)',
    file: 'src/ui/viewsPanel.ts',
    anchor: '            const status = x.sameOutput',
    replace: '            const status = x.alt % 2 === 0',
    owner: CLAIM('review G1: the views exhibit says a rerun is a coupled witness'),
  },
  {
    id: 'M20', what: 'review G1: the witness-not-proof statement hidden',
    file: 'src/ui/viewsPanel.ts',
    anchor: "{ id: 'vw-scope' })",
    replace: "{ id: 'vw-scope', hidden: true })",
    owner: CLAIM('review G1: the views exhibit says a rerun is a coupled witness'),
  },
  {
    id: 'M21', what: 'review G2: the MAC comparison’s dealer and 2^-64 error statement hidden',
    file: 'src/ui/liesPanel.ts',
    anchor: "{ id: 'li-mac-scope' })",
    replace: "{ id: 'li-mac-scope', hidden: true })",
    owner: CLAIM('review G2: flow and round are defined beside the cost table'),
  },
  {
    id: 'M22', what: 'review G3: the worked XOR recombines Alice’s share with itself',
    file: 'src/ui/wiresPanel.ts',
    anchor: 'Recombined: ${x.alice} ⊕ ${x.bob} = ${x.alice! ^ x.bob!}',
    replace: 'Recombined: ${x.alice} ⊕ ${x.bob} = ${x.alice! ^ x.alice!}',
    owner: CLAIM('review G3: a one-XOR, one-AND worked example'),
  },
  {
    id: 'M23', what: 'review G2: the flow and round definitions dropped from the cost table',
    file: 'src/ui/beaverPanel.ts',
    anchor: "h('dl', { class: 'msg-fields', id: 'bv-terms' },",
    replace: "h('dl', { class: 'msg-fields', id: 'bv-terms-gone' },",
    owner: CLAIM('review G2: flow and round are defined beside the cost table'),
  },
  {
    id: 'M18', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
