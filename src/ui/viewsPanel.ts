import { CIRCUITS, parseNibble, plainOutput, type CircuitId, type PartyId } from '../gmw/circuit';
import { twoWorlds, type ViewsRun } from '../gmw/views';
import { control, h, note, numberInput, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { circuitSelect, outputWords, short } from './fmt';

const KIND_WORDS: Record<string, string> = {
  'circuit-hash': 'circuit hash', 'input-share': 'input share', 'ot-setup': 'OT setup S', 'ot-choose': 'OT choice R', 'ot-table': 'OT table (4 masked bits)', 'output-share': 'output share',
};

export function renderViewsPanel(root: HTMLElement): void {
  const circuit = circuitSelect('vw-circuit', 'gt4');
  const viewer = select('vw-viewer', [['A', 'Alice’s view (Bob’s input varies)'], ['B', 'Bob’s view (Alice’s input varies)']], 'A');
  const aIn = numberInput('vw-a', '11', 4);
  const bIn = numberInput('vw-b', '6', 4);
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'vw-run' }, 'Rerun for all 16 inputs of the other party');
  const out = h('div', { id: 'vw-out', 'aria-live': 'polite' });

  function paint(r: ViewsRun): void {
    const me = r.viewer === 'A' ? 'Alice' : 'Bob';
    const them = r.viewer === 'A' ? 'Bob' : 'Alice';
    const same = r.rows.filter((x) => x.sameOutput);
    const perfect = same.every((x) => x.identical === true);
    const computational = same.every((x) => x.differing === x.unopenedDiffs);
    const c = CIRCUITS[r.circuit];
    out.replaceChildren(
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': `${me}’s view under each input of ${them}’s`, tabindex: '0' },
        h('table', { class: 'compare-table', id: 'vw-table' },
          h('caption', { class: 'sr-caption' }, `For each of the 16 inputs ${them} might hold: the output, and whether a rerun gives ${me} the same messages`),
          h('thead', {}, h('tr', {}, ...[`${them}’s input`, 'Output', 'Status', `${me}’s view in a rerun`].map((t) => h('th', { scope: 'col' }, t)))),
          h('tbody', {}, ...r.rows.map((x) => {
            const out2 = r.viewer === 'A' ? plainOutput(c, r.a, x.alt) : plainOutput(c, x.alt, r.b);
            const actual = x.alt === (r.viewer === 'A' ? r.b : r.a);
            let cell: string;
            if (!x.sameOutput) cell = '— not rerun: the output already rules this input out, and the view contains the output';
            else if (x.identical) cell = `✓ identical: all ${x.messages} messages, byte for byte${actual ? ' (the real input)' : ''}`;
            else if (x.differing === x.unopenedDiffs) cell = `✓ identical in everything ${me} can open; ${x.unopenedDiffs} OT table${x.unopenedDiffs === 1 ? '' : 's'} differ only in entries ${me} cannot decrypt`;
            else cell = `✕ ${x.differing} messages differ`;
            const status = x.sameOutput
              ? h('span', { class: 'status-chip status-compatible', 'data-status': 'compatible' }, h('span', { 'aria-hidden': 'true' }, '◆ '), 'Output-compatible: coupled rerun')
              : h('span', { class: 'status-chip status-ruled-out', 'data-status': 'ruled-out' }, h('span', { 'aria-hidden': 'true' }, '○ '), 'Ruled out by the output');
            return h('tr', { 'data-alt': String(x.alt), 'data-same-output': String(x.sameOutput), class: actual ? 'row-mine' : x.sameOutput ? '' : 'row-ruled-out' },
              h('th', { scope: 'row' }, String(x.alt)), h('td', {}, outputWords(r.circuit, out2)), h('td', {}, status), h('td', {}, cell));
          })),
        ),
      ),
      r.viewer === 'A'
        ? perfect
          ? verdict('pass', `ALICE’S VIEW IS THE SAME FOR ALL ${same.length} INPUTS OF BOB’S THAT GIVE THIS OUTPUT — she cannot tell which one he holds, even with unlimited computing power.`)
          : verdict('fail', 'ALICE’S VIEW DIFFERS BETWEEN INPUTS WITH THE SAME OUTPUT.')
        : computational
          ? verdict('pass', `EVERYTHING BOB CAN OPEN IS THE SAME FOR ALL ${same.length} INPUTS OF ALICE’S THAT GIVE THIS OUTPUT — the only differences sit under OT keys he cannot compute.`)
          : verdict('fail', 'BOB’S VIEW DIFFERS IN SOMETHING HE CAN OPEN.'),
      h('p', { class: 'help' }, r.viewer === 'A'
        ? 'How each rerun is built: Bob keeps the input-share bits he sent, and for each OT picks the scalar that makes the same point R for his new choice (exhibit 02’s Lemma 1). The lab can find those scalars because it knows Alice’s secret y; Bob could not. This half of the guarantee is perfect.'
        : 'How each rerun is built: Alice keeps her input-share bits and y, and for each AND gate picks her random share so that the one entry Bob opens is unchanged. The other three entries may change, but they sit under keys SHA-256(…, y·R − j·y·S) that Bob cannot compute without solving the Diffie–Hellman problem. This half of the guarantee is computational.'),
      h('h3', {}, `${me}’s view in the real run`),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': `The messages ${me} received`, tabindex: '0' },
        h('table', { class: 'compare-table', id: 'vw-view' },
          h('caption', { class: 'sr-caption' }, `Every message ${me} received, in order`),
          h('thead', {}, h('tr', {}, ...['Flow', 'Message', 'Gate', 'Contents'].map((t) => h('th', { scope: 'col' }, t)))),
          h('tbody', {}, ...r.view.map((m) => h('tr', {}, h('td', { class: 'num' }, String(m.flow)), h('td', {}, KIND_WORDS[m.kind] ?? m.kind), h('td', {}, m.gate ?? ''), h('td', {}, h('code', {}, short(m.data)))))),
        ),
      ),
      rawData('vw-raw', `Every rerun as data, and ${me}’s view`, { circuit: r.circuit, viewer: r.viewer, a: r.a, b: r.b, gates: c.gates, outputs: c.outputs, rows: r.rows, view: r.view }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', r.viewer === 'A' ? (perfect ? 'view-identical' : 'view-differs') : (computational ? 'view-identical-computational' : 'view-differs'));
  }
  function render(): void {
    const a = parseNibble(aIn.value), b = parseNibble(bIn.value);
    for (const [el, v] of [[aIn, a], [bIn, b]] as const) if (v === null) el.setAttribute('aria-invalid', 'true'); else el.removeAttribute('aria-invalid');
    if (a === null || b === null) {
      out.replaceChildren(verdict('fail', 'INPUT REFUSED — a and b are whole numbers from 0 to 15.'));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    paint(twoWorlds(circuit.value as CircuitId, viewer.value as PartyId, a, b));
  }
  run.addEventListener('click', render);
  root.replaceChildren(
    panelIntro(
      'What each party sees',
      'A party’s view is everything it receives: the other’s input shares, the OT messages, the output shares. GMW promises that a view says nothing beyond the output. Here that promise is illustrated with the bookkeeping a simulation proof uses: keep one party’s view fixed, change the other party’s input to every value that gives the same output, and rerun the real protocol with coins chosen to match.',
      'If the reruns can hand the viewer exactly the same messages, the view cannot say which input was used.',
    ),
    Object.assign(note('caveat', h('strong', {}, 'A witness, not the proof. '), 'Each rerun is one coupled example execution: the lab, which knows both parties’ secrets, solves for the other party’s coins so that the viewer receives the same messages. The security statement itself is about distributions over all the coins. For Alice’s view it is exact: the coin change (x ↦ x + (c − c′)·y for each OT) is a one-to-one map of uniform scalars onto uniform scalars, so her view has the same distribution whichever compatible input Bob holds. For Bob’s view it is computational: the distributions differ in OT entries he cannot open, and are indistinguishable to him only if computational Diffie–Hellman is hard in ristretto255, with SHA-256 modelled as a random oracle. One rerun per input shows the coupling exists; it does not by itself prove either statement.'), { id: 'vw-scope' }),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'Whose view, which circuit, which inputs'),
      control('vw-circuit', 'Circuit', selectWrap(circuit)),
      control('vw-viewer', 'Viewpoint', selectWrap(viewer)),
      h('div', { class: 'input-row two-up' }, control('vw-a', 'Alice’s a (0–15)', aIn), control('vw-b', 'Bob’s b (0–15)', bIn)),
      h('div', { class: 'action-row' }, run)),
    out,
    threatModel({
      attacker: 'One party, semi-honest, keeping its full view.',
      access: 'Every message it received, its own coins and input, and the output.',
      trusted: 'The other party follows the protocol; for Bob’s view, that he cannot compute Diffie–Hellman in ristretto255.',
      success: 'Two inputs with the same output that the view tells apart.',
      notShown: 'What the output itself reveals (a > b does say something about b), and anything about a lying party — exhibit 05.',
    }),
  );
  render();
}
