import { CIRCUITS, andDepth, parseNibble, type CircuitId } from '../gmw/circuit';
import { runGmw, type RunResult } from '../gmw/protocol';
import { control, evidenceRetired, h, numberInput, panelIntro, rawData, selectWrap, threatModel, verdict } from './dom';
import { bitCell, circuitSelect, outputWords } from './fmt';

const OP_WORDS = { IN: 'input', XOR: 'XOR (local)', NOT: 'NOT (Alice flips)', AND: 'AND (one OT)' } as const;

function gateText(r: RunResult, id: string): string {
  const w = r.wires.find((x) => x.id === id)!;
  if (w.op === 'IN') return `${id[0] === 'a' ? 'Alice' : 'Bob'}’s bit ${id.slice(1)}`;
  return `${OP_WORDS[w.op]} of ${w.in.join(', ')}`;
}

export function renderWiresPanel(root: HTMLElement): void {
  const circuit = circuitSelect('wr-circuit', 'gt4');
  const aIn = numberInput('wr-a', '11', 4);
  const bIn = numberInput('wr-b', '6', 4);
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'wr-run' }, 'Share the inputs and run');
  const out = h('div', { id: 'wr-out', 'aria-live': 'polite' });
  let last: RunResult | null = null;
  let shown = 0;

  function table(r: RunResult): HTMLElement {
    const rows = r.wires.filter((w) => w.layer <= shown);
    return h(
      'div',
      { class: 'table-wrap', role: 'region', 'aria-label': 'Every wire’s two shares', tabindex: '0' },
      h(
        'table',
        { class: 'compare-table wire-table', id: 'wr-table' },
        h('caption', { class: 'sr-caption' }, 'Every wire: the gate that makes it, its AND layer, Alice’s share, Bob’s share, their XOR and the value in the clear'),
        h('thead', {}, h('tr', {}, ...['Wire', 'Gate', 'AND layer', 'Alice’s share', 'Bob’s share', 'Alice ⊕ Bob', 'In the clear'].map((c) => h('th', { scope: 'col' }, c)))),
        h('tbody', {}, ...rows.map((w) => {
          const ok = (w.alice! ^ w.bob!) === w.plain;
          return h('tr', { 'data-wire': w.id, 'data-layer': String(w.layer), class: r.circuit && CIRCUITS[r.circuit].outputs.includes(w.id) ? 'row-mine' : '' },
            h('th', { scope: 'row' }, h('code', {}, w.id)),
            h('td', {}, gateText(r, w.id)),
            h('td', { class: 'num' }, String(w.layer)),
            bitCell(w.alice, 'share-a'), bitCell(w.bob, 'share-b'),
            h('td', { class: 'num bit' }, String(w.alice! ^ w.bob!)),
            h('td', { class: 'num bit' }, `${w.plain} ${ok ? '✓' : '✕'}`),
          );
        })),
      ),
    );
  }

  function paint(): void {
    const r = last!;
    const depth = andDepth(CIRCUITS[r.circuit]);
    const prev = h('button', { type: 'button', class: 'btn btn-ghost', id: 'wr-prev' }, '◀ One AND layer back');
    const next = h('button', { type: 'button', class: 'btn btn-ghost', id: 'wr-next' }, 'One AND layer on ▶');
    if (shown === 0) prev.setAttribute('disabled', '');
    if (shown === depth) next.setAttribute('disabled', '');
    prev.addEventListener('click', () => { shown = Math.max(0, shown - 1); paint(); document.getElementById('wr-prev')?.focus(); });
    next.addEventListener('click', () => { shown = Math.min(depth, shown + 1); paint(); document.getElementById('wr-next')?.focus(); });
    const everyWire = r.wires.every((w) => (w.alice! ^ w.bob!) === w.plain);
    const ok = everyWire && r.aliceOutput === r.plain && r.bobOutput === r.plain && r.aborted === null;
    out.replaceChildren(
      h('p', {}, `Circuit: ${CIRCUITS[r.circuit].name} — ${r.wires.length} wires, ${r.ots.length} AND gates, AND depth ${depth}. `,
        'Alice outputs ', h('strong', { 'data-field': 'alice-output' }, outputWords(r.circuit, r.aliceOutput)), ', Bob outputs ', h('strong', { 'data-field': 'bob-output' }, outputWords(r.circuit, r.bobOutput)), '.'),
      ok
        ? verdict('pass', `THE SHARES RECOMBINE — on every one of the ${r.wires.length} wires Alice’s bit XOR Bob’s bit is the value in the clear, and both output ${outputWords(r.circuit, r.plain)}.`)
        : verdict('fail', 'A WIRE DID NOT RECOMBINE.'),
      h('div', { class: 'stepper-controls' }, prev, next, h('span', { class: 'step-progress', id: 'wr-progress', role: 'status' }, `Showing inputs and AND layers up to ${shown} of ${depth}`)),
      h('p', { class: 'help' }, 'Read one column at a time: Alice’s shares alone are fair coin flips, and so are Bob’s. Only the XOR of the two — which neither party ever sees, except on the output wires — is the value in the clear. The highlighted rows are the outputs, the only wires whose shares the parties swap.'),
      table(r),
      rawData('wr-raw', 'The run as data: circuit, inputs, every share and the outputs', {
        circuit: r.circuit, gates: CIRCUITS[r.circuit].gates, outputs: CIRCUITS[r.circuit].outputs, a: r.a, b: r.b,
        wires: r.wires.map((w) => ({ id: w.id, alice: w.alice, bob: w.bob })), aliceOutput: r.aliceOutput, bobOutput: r.bobOutput,
      }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'recombine' : 'no-recombine');
  }

  let shownFor: string | null = null;
  const inputsKey = (): string => [circuit.value, aIn.value.trim(), bIn.value.trim()].join('|');
  function retireIfChanged(): void {
    if (shownFor === null || inputsKey() === shownFor) return;
    shownFor = null;
    last = null;
    out.replaceChildren(evidenceRetired('The shares that were here belonged to the earlier circuit or inputs, and you changed them. Press “Share the inputs and run” to run again.'));
  }
  for (const el of [circuit, aIn, bIn]) { el.addEventListener('change', retireIfChanged); el.addEventListener('input', retireIfChanged); }

  function render(): void {
    shownFor = null;
    const a = parseNibble(aIn.value), b = parseNibble(bIn.value);
    for (const [el, v] of [[aIn, a], [bIn, b]] as const) if (v === null) el.setAttribute('aria-invalid', 'true'); else el.removeAttribute('aria-invalid');
    if (a === null || b === null) {
      out.replaceChildren(verdict('fail', 'INPUT REFUSED — a and b are 4-bit numbers: whole numbers from 0 to 15.'));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    last = runGmw(circuit.value as CircuitId, a, b);
    shown = andDepth(CIRCUITS[last.circuit]);
    paint();
    shownFor = inputsKey();
  }
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'Shares on every wire',
      'Alice and Bob each hold a secret number and want one answer computed from both — who is richer, the sum, whether they are equal — without showing the other their number. GMW, named for Goldreich, Micali and Wigderson (1987) and run here in the form Goldreich later wrote down, expresses the computation as a circuit of XOR, AND and NOT gates and splits every wire into two bits, one for each party, that XOR to the true value.',
      'XOR and NOT gates cost nothing: each party works on its own bits. Every AND gate needs the two to talk — here through an oblivious transfer (exhibit 02). At the end they swap their shares of the output wires, and only those.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The circuit and the two secrets'),
      control('wr-circuit', 'Circuit', selectWrap(circuit)),
      h('div', { class: 'input-row two-up' },
        control('wr-a', 'Alice’s a (0–15)', aIn),
        control('wr-b', 'Bob’s b (0–15)', bIn)),
      h('div', { class: 'action-row' }, run)),
    out,
    threatModel({
      attacker: 'Either party, semi-honest: it follows the protocol exactly and studies everything it receives.',
      access: 'Its own input, its own coins, and every message the other party sends it.',
      trusted: 'Both parties follow the protocol; the OT is Chou–Orlandi on ristretto255 with SHA-256; the channel delivers messages unaltered.',
      success: 'The party learns something about the other’s input beyond what the output already says.',
      notShown: 'That a single column really says nothing — exhibit 04 reruns the protocol to show it — and what happens when a party lies (exhibit 05).',
    }),
  );
  render();
}
