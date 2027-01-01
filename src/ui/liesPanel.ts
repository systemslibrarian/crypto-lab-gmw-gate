import { parseNibble } from '../gmw/circuit';
import { runGmw, type CheckRow } from '../gmw/protocol';
import { runAuthenticated } from '../gmw/auth';
import { checkList } from './checks';
import { brokenBadge, control, evidenceRetired, h, note, numberInput, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

export const NEGATIVE_CLAIM =
  'GMW as built here is secure against semi-honest parties only. If Bob deviates — here he flips his share of one output wire — Alice outputs a wrong sum, and every check her side of the protocol makes passes: nothing in semi-honest GMW can notice.';

const DEVIATIONS: [string, string, string[]][] = [
  ['s4', 'Bob flips his share of s4, the sum’s 16s bit', ['s4']],
  ['all-out', 'Bob flips his share of every output bit', ['s0', 's1', 's2', 's3', 's4']],
  ['t2', 'Bob flips his share of t2, inside the circuit', ['t2']],
  ['none', 'Bob follows the protocol', []],
];

const explained = (a: number, s: number): boolean => s - a >= 0 && s - a <= 15;

export function renderLiesPanel(root: HTMLElement): void {
  const protocol = select('li-protocol', [['gmw', 'Semi-honest GMW (AND by OT) — the protocol of this lab'], ['mac', 'Comparison, not a full actively secure protocol: MAC on every share, trusted dealer']], 'gmw');
  const deviation = select('li-deviation', DEVIATIONS.map(([v, t]): [string, string] => [v, t]), 's4');
  const aIn = numberInput('li-a', '9', 4);
  const bIn = numberInput('li-b', '5', 4);
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'li-run' }, 'Run the adder with Bob as chosen');
  const out = h('div', { id: 'li-out', 'aria-live': 'polite' });

  let shownFor: string | null = null;
  const inputsKey = (): string => [protocol.value, deviation.value, aIn.value.trim(), bIn.value.trim()].join('|');
  /** A result belongs to the controls it was run with: a real change retires it; re-selecting the same value does not. */
  function retireIfChanged(): void {
    if (shownFor === null || inputsKey() === shownFor) return;
    shownFor = null;
    out.replaceChildren(evidenceRetired('The result that was here belonged to the earlier settings, and you changed them. Press “Run the adder with Bob as chosen” to run again.'));
  }
  for (const el of [protocol, deviation, aIn, bIn]) { el.addEventListener('change', retireIfChanged); el.addEventListener('input', retireIfChanged); }

  function render(): void {
    shownFor = null;
    const a = parseNibble(aIn.value), b = parseNibble(bIn.value);
    for (const [el, v] of [[aIn, a], [bIn, b]] as const) if (v === null) el.setAttribute('aria-invalid', 'true'); else el.removeAttribute('aria-invalid');
    if (a === null || b === null) {
      out.replaceChildren(verdict('fail', 'INPUT REFUSED — a and b are whole numbers from 0 to 15.'));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    const dev = DEVIATIONS.find(([v]) => v === deviation.value)!;
    const flips = dev[2];
    const plain = a + b;
    let checks: CheckRow[];
    let aliceOutput: number | null;
    let abortReason: string | null;
    let data: unknown;
    if (protocol.value === 'gmw') {
      const r = runGmw('add4', a, b, { flips });
      checks = r.checks;
      aliceOutput = r.aliceOutput;
      abortReason = r.aborted?.reason ?? null;
      data = { protocol: 'gmw', deviation: dev[0], flips, a, b, aliceOutput, plain, checks, messages: r.messages.filter((m) => m.kind === 'output-share' || m.kind === 'input-share') };
    } else {
      const r = runAuthenticated('add4', a, b, { flips });
      checks = r.checks;
      aliceOutput = r.aliceOutput;
      abortReason = r.aborted?.reason ?? null;
      data = { protocol: 'mac', deviation: dev[0], flips, a, b, aliceOutput, plain, checks, macChecks: r.macChecks, aborted: r.aborted };
    }
    const allGreen = checks.length > 0 && checks.every((c) => c.ok && c.enforced);
    const wrong = aliceOutput !== null && aliceOutput !== plain;
    const fixture = protocol.value === 'gmw' && allGreen && wrong;
    let v: HTMLElement;
    let key: string;
    if (abortReason !== null) {
      v = verdict('pass', `ALICE ABORTED — ${abortReason}. She outputs nothing rather than a wrong sum.`);
      key = 'aborted';
    } else if (fixture) {
      v = verdict('alarm', `EVERY CHECK PASSED — AND ALICE’S ANSWER IS WRONG: she output ${aliceOutput}; the honest sum is ${plain}${explained(a, aliceOutput!) ? '' : `, and no input of Bob’s from 0 to 15 gives ${aliceOutput}`}.`);
      key = 'all-checks-passed-output-wrong';
    } else if (wrong) {
      v = verdict('alarm', `ALICE’S ANSWER IS WRONG: she output ${aliceOutput}, the honest sum is ${plain}.`);
      key = 'output-wrong';
    } else {
      v = verdict('pass', `ALICE’S ANSWER IS RIGHT: ${aliceOutput} = ${a} + ${b}.${flips.length ? ' This lie happened not to change the sum — try other inputs.' : ''}`);
      key = 'output-right';
    }
    v.setAttribute('data-verdict', key);
    out.replaceChildren(
      protocol.value === 'mac' ? brokenBadge('Comparison only: a trusted dealer hands out authenticated shares and triples. This is not how GMW works, and no dealer exists in the other exhibits.') : '',
      h('p', {}, `Alice holds a = ${a}, Bob b = ${b}. ${dev[1]}. Alice’s output: `, h('strong', { 'data-field': 'alice-output' }, aliceOutput === null ? 'none (she aborted)' : String(aliceOutput)), '; the honest sum: ', h('span', { 'data-field': 'plain' }, String(plain)), '.'),
      h('h3', {}, 'The checks Alice makes'),
      checkList('li-checks', checks, 'The checks Alice makes on what Bob sends'),
      v,
      fixture ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What semi-honest GMW does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',
      rawData('li-raw', 'The run as data: the checks, and every input and output share sent', data),
    );
    shownFor = inputsKey();
  }
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'A party that lies',
      'Every exhibit so far assumed both parties follow the protocol and only look — the “semi-honest” (or passive) model GMW’s protocol is built for. Now Bob lies: he flips one of his shares and sends the flipped bit as if nothing happened. A flipped bit is still a bit; a flipped share is still a perfectly well-formed share.',
      'Run the adder with Alice’s 9 and Bob’s 5, then switch to the comparison protocol, where every share carries a message authentication code (MAC) that Bob can forge only by guessing a secret 64-bit key, and run the same lie.',
    ),
    Object.assign(note('caveat', h('strong', {}, 'What the MAC comparison is, and is not. '), 'A teaching contrast, not a full actively secure protocol. Its authenticated input masks and AND triples come from a trusted dealer, a stand-in for the preprocessing (offline) phase that TinyOT or SPDZ run between the parties and that this lab does not build. Its checks have a finite authentication error: a cheating Bob who guesses Alice’s 64-bit MAC key passes every check, with probability 2⁻⁶⁴ per guess. The semi-honest GMW of the other exhibits has no dealer.'), { id: 'li-mac-scope' }),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The protocol, Bob’s behaviour and the inputs'),
      control('li-protocol', 'Protocol', selectWrap(protocol)),
      control('li-deviation', 'Bob', selectWrap(deviation)),
      h('div', { class: 'input-row two-up' }, control('li-a', 'Alice’s a (0–15)', aIn), control('li-b', 'Bob’s b (0–15)', bIn)),
      h('div', { class: 'action-row' }, run)),
    out,
    threatModel({
      attacker: 'Bob, malicious: he may send anything, here a flipped share.',
      access: 'Everything a semi-honest Bob has, and control of every message he sends.',
      trusted: 'Alice follows the protocol and makes every check it has. In the comparison, a trusted dealer and 64-bit MACs.',
      success: 'Alice outputs a wrong sum and does not notice.',
      notShown: 'How a real malicious-secure protocol gets authenticated triples without a dealer (TinyOT’s OT-based offline phase, SPDZ — see SPDZ Forge), or GMW’s own compiler, which makes each party prove in zero knowledge that it followed the protocol. Both cost far more than the semi-honest protocol.',
    }),
  );
}
