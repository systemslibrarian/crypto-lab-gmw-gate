import { CIRCUITS, parseNibble } from '../gmw/circuit';
import { costs, type CostRun } from '../gmw/scenarios';
import { control, h, numberInput, panelIntro, rawData, threatModel, verdict } from './dom';
import { outputWords } from './fmt';

export function renderBeaverPanel(root: HTMLElement): void {
  const aIn = numberInput('bv-a', '9', 4);
  const bIn = numberInput('bv-b', '5', 4);
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'bv-run' }, 'Run all three circuits both ways');
  const out = h('div', { id: 'bv-out', 'aria-live': 'polite' });

  function paint(r: CostRun): void {
    const agree = r.rows.every((x) => x.output === x.plain);
    const t = r.triple;
    out.replaceChildren(
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Cost of each circuit by OT and by Beaver triples', tabindex: '0' },
        h('table', { class: 'compare-table', id: 'bv-table' },
          h('caption', { class: 'sr-caption' }, 'For each circuit and method: AND gates, AND depth, oblivious transfers and message flows before and during the computation, and the output'),
          h('thead', {}, h('tr', {}, ...['Circuit', 'AND gates', 'AND depth', 'AND gates by', 'OTs before the inputs', 'OTs with the inputs', 'Flows before the inputs', 'Flows with the inputs', 'Output'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...r.rows.map((x) => h('tr', { 'data-circuit': x.circuit, 'data-mode': x.mode },
            h('th', { scope: 'row' }, CIRCUITS[x.circuit].name),
            h('td', { class: 'num' }, String(x.ands)),
            h('td', { class: 'num' }, String(x.depth)),
            h('td', {}, x.mode === 'ot' ? '1-out-of-4 OT per gate' : 'Beaver triple (two 1-out-of-2 OTs)'),
            h('td', { class: 'num', 'data-field': 'ots-offline' }, String(x.otsOffline)),
            h('td', { class: 'num', 'data-field': 'ots-online' }, String(x.otsOnline)),
            h('td', { class: 'num', 'data-field': 'flows-offline' }, String(x.flowsOffline)),
            h('td', { class: 'num', 'data-field': 'flows-online' }, String(x.flowsOnline)),
            h('td', {}, `${outputWords(x.circuit, x.output)} ${x.output === x.plain ? '✓' : '✕'}`),
          ))),
        ),
      ),
      agree
        ? verdict('pass', 'SAME ANSWERS, DIFFERENT COSTS — both methods give every circuit’s true output. By OT each AND layer costs two flows while the inputs are live; with triples it costs one, and every OT moves before the inputs exist.')
        : verdict('fail', 'THE TWO METHODS DISAGREE.'),
      h('dl', { class: 'msg-fields', id: 'bv-terms' },
        h('dt', {}, 'Flow'), h('dd', {}, 'One step of the transcript: every message that can be sent at once, in one direction or both. A message goes one flow after the latest message it depends on. A Beaver opening, where both parties send their d and e at the same time, is one flow; an OT, a choice one way and then an answer the other, is two.'),
        h('dt', {}, 'Round'), h('dd', {}, 'Not counted in the table, because the word is used two ways: a round trip (two flows), or, as in Beaver’s “one round of open communication”, one simultaneous exchange (one flow). Read any round count with its definition.'),
        h('dt', {}, 'AND depth'), h('dd', {}, 'The most AND gates on any path from an input to an output. Each AND layer waits for the one before.'),
      ),
      h('p', { class: 'help' }, 'The counts come from the transcripts of the runs above. With AND depth d, the OT method takes 2d + 2 flows — inputs, then a choice and an answer per layer, then the outputs — and Beaver’s takes d + 2 once the triples are ready.'),
      h('h3', {}, 'One Beaver multiplication, opened up'),
      h('p', {}, `The adder’s first AND gate, ${t.gate}: x = ${t.x} and y = ${t.yv}. The triple was made before the inputs existed: u = ${t.uA} ⊕ ${t.uB}, v = ${t.vA} ⊕ ${t.vB}, w = ${t.wA} ⊕ ${t.wB}, and w = u ∧ v (${t.wA ^ t.wB} = ${(t.uA ^ t.uB) & (t.vA ^ t.vB)}).`),
      h('p', { class: 'eq-derivation', id: 'bv-formula' }, `Both open d = x ⊕ u = ${t.d} and e = y ⊕ v = ${t.e}. Then z = w ⊕ (d ∧ v) ⊕ (e ∧ u) ⊕ (d ∧ e): Alice’s share ${t.zA}, Bob’s ${t.zB}, together ${t.zA ^ t.zB} = x ∧ y = ${t.x & t.yv} ${((t.zA ^ t.zB) === (t.x & t.yv)) ? '✓' : '✕'}.`),
      h('p', { class: 'help' }, 'd and e are x and y each hidden by a fresh random bit, so opening them says nothing. This is Beaver’s “circuit randomization” (1991): all the expensive work happens before anyone knows the inputs.'),
      rawData('bv-raw', 'The cost comparison as data: every circuit’s gates and counts', r),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', agree ? 'both-agree' : 'disagree');
  }
  function render(): void {
    const a = parseNibble(aIn.value), b = parseNibble(bIn.value);
    for (const [el, v] of [[aIn, a], [bIn, b]] as const) if (v === null) el.setAttribute('aria-invalid', 'true'); else el.removeAttribute('aria-invalid');
    if (a === null || b === null) {
      out.replaceChildren(verdict('fail', 'INPUT REFUSED — a and b are whole numbers from 0 to 15.'));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    paint(costs(a, b));
  }
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'Beaver triples, side by side',
      'An oblivious transfer needs public-key arithmetic while the inputs are live, and each layer of AND gates waits for the one before. Donald Beaver’s trick (1991) moves that work earlier: before the inputs exist, the parties make one random “triple” per AND gate — shares of random bits u and v and of their product w = u ∧ v. Here each triple is made from two ordinary 1-out-of-2 OTs.',
      'When the inputs arrive, each AND costs only one exchange of two bits. Run the three circuits both ways and compare the counts.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The two secrets, used in all three circuits'),
      h('div', { class: 'input-row two-up' }, control('bv-a', 'Alice’s a (0–15)', aIn), control('bv-b', 'Bob’s b (0–15)', bIn)),
      h('div', { class: 'action-row' }, run)),
    out,
    threatModel({
      attacker: 'Either party, semi-honest, as in exhibit 01.',
      access: 'Its own shares of every triple, and the opened d and e.',
      trusted: 'Both parties follow the protocol while making the triples and while using them; a triple is used once.',
      success: 'The opened d or e reveals something about an input.',
      notShown: 'Triples made by OT extension or by a dealer; reusing a triple (which leaks); checking triples against a lying party, which SPDZ-style protocols do (see SPDZ Forge).',
    }),
  );
  render();
}
