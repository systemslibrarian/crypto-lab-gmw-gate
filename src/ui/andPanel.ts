import { oneAnd, type OneAnd } from '../gmw/scenarios';
import { control, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { short } from './fmt';

const BIT: [string, string][] = [['0', '0'], ['1', '1']];

export function renderAndPanel(root: HTMLElement): void {
  const sel = (id: string, v: string) => select(id, BIT, v);
  const xA = sel('an-xa', '1'), yA = sel('an-ya', '0'), xB = sel('an-xb', '0'), yB = sel('an-yb', '1');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'an-run' }, 'Run one oblivious transfer');
  const out = h('div', { id: 'an-out', 'aria-live': 'polite' });

  function paint(r: OneAnd): void {
    const x = r.xA ^ r.xB, y = r.yA ^ r.yB;
    const ok = (r.zA ^ r.zB) === (x & y);
    const hidden = r.lemma.every((l) => l.sameR);
    out.replaceChildren(
      h('ol', { class: 'steps' },
        h('li', { class: 'step' }, h('p', { class: 'step-head' }, h('strong', {}, '1. Alice sets up once. '), 'She draws a secret scalar y and sends S = y·B:'), h('code', { class: 'field-value', 'data-field': 'S' }, r.S)),
        h('li', { class: 'step' }, h('p', { class: 'step-head' }, h('strong', {}, '2. Bob chooses. '), `His shares are (${r.xB}, ${r.yB}), so he wants entry ${r.choice} of Alice’s four. He draws x and sends R = ${r.choice}·S + x·B — a point that looks the same whichever entry he wants:`), h('code', { class: 'field-value', 'data-field': 'R' }, r.R)),
        h('li', { class: 'step' }, h('p', { class: 'step-head' }, h('strong', {}, '3. Alice fills her table. '), `She draws her share s = ${r.s} and, for each possible pair of Bob’s shares (i, j), writes s ⊕ ((${r.xA} ⊕ i) ∧ (${r.yA} ⊕ j)). She derives four keys k_j = SHA-256(…, y·R − j·y·S) and sends each entry XOR the low bit of its key.`)),
        h('li', { class: 'step' }, h('p', { class: 'step-head' }, h('strong', {}, '4. Bob opens one. '), `His key SHA-256(…, x·S) equals k_${r.choice} and no other, so he can read entry ${r.choice} — ${r.zB} — and nothing else.`)),
      ),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Alice’s table and the OT', tabindex: '0' },
        h('table', { class: 'compare-table', id: 'an-table' },
          h('caption', { class: 'sr-caption' }, 'Alice’s four entries, the key that locks each, the pad bit and what she sends'),
          h('thead', {}, h('tr', {}, ...['Entry j', 'Bob’s shares (i, j)', 'Alice’s entry', 'Key k_j (SHA-256)', 'Pad bit', 'Sent', 'Bob can open?'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...r.table.map((t, j) => h('tr', { 'data-entry': String(j), class: j === r.choice ? 'row-mine' : '' },
            h('th', { scope: 'row' }, String(j)),
            h('td', {}, `(${j >> 1}, ${j & 1})`),
            h('td', { class: 'num bit' }, String(t)),
            h('td', {}, h('code', {}, short(r.keys[j]))),
            h('td', { class: 'num bit' }, String(r.pads[j])),
            h('td', { class: 'num bit' }, String(r.ciphertexts[j])),
            h('td', {}, j === r.choice ? `✓ yes — his key matches, he reads ${r.zB}` : '✕ no — his key does not match'),
          ))),
        ),
      ),
      ok
        ? verdict('pass', `THE PRODUCT CHECKS — Alice’s share ${r.zA} ⊕ Bob’s share ${r.zB} = ${r.zA ^ r.zB}, and x ∧ y = (${r.xA} ⊕ ${r.xB}) ∧ (${r.yA} ⊕ ${r.yB}) = ${x & y}.`)
        : verdict('fail', 'THE PRODUCT DID NOT CHECK.'),
      h('h3', {}, 'Why Alice learns nothing about Bob’s choice'),
      h('p', { class: 'help' }, 'Chou and Orlandi’s Lemma 1: for every entry Bob might have wanted there is a scalar that gives exactly the R he sent. The lab can compute them because it knows y — Bob and Alice each know only their own half.'),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'The same R for every choice', tabindex: '0' },
        h('table', { class: 'compare-table', id: 'an-lemma' },
          h('caption', { class: 'sr-caption' }, 'For each choice c, the scalar x′ = x + (chosen − c)·y and whether c·S + x′·B is the R Bob sent'),
          h('thead', {}, h('tr', {}, ...['If Bob wanted entry', 'x′ = x + (' + r.choice + ' − c)·y', 'c·S + x′·B = R?'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...r.lemma.map((l) => h('tr', { 'data-c': String(l.c) }, h('th', { scope: 'row' }, String(l.c)), h('td', {}, h('code', {}, short(l.x))), h('td', {}, l.sameR ? '✓ same R' : '✕ different'))))),
      ),
      hidden ? verdict('pass', 'THE CHOICE IS HIDDEN — all four choices fit the same R, so R says nothing about which entry Bob took.') : verdict('fail', 'R DEPENDS ON THE CHOICE.'),
      rawData('an-raw', 'The OT as data: scalars, points, keys and bits', r),
    );
    const vs = out.querySelectorAll('.verdict');
    vs[0]?.setAttribute('data-verdict', ok ? 'product' : 'no-product');
    vs[1]?.setAttribute('data-verdict', hidden ? 'choice-hidden' : 'choice-visible');
  }
  run.addEventListener('click', () => paint(oneAnd(+xA.value, +yA.value, +xB.value, +yB.value)));
  root.replaceChildren(
    panelIntro(
      'An AND gate by oblivious transfer',
      'XOR is free, but AND is not: (xA ⊕ xB) ∧ (yA ⊕ yB) mixes the two parties’ bits. GMW’s answer is for Alice to prepare the answer for every pair of shares Bob might hold — four entries, each already masked by her own random share — and for Bob to take exactly one of them without Alice learning which.',
      'That is a 1-out-of-4 oblivious transfer (OT; Rabin 1981, and in this form Even, Goldreich and Lempel). This one is Chou and Orlandi’s “simplest” OT on the ristretto255 group, computed in your browser. Pick the four share bits and run it.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The four share bits going into one AND gate'),
      h('div', { class: 'input-row four-up' },
        control('an-xa', 'Alice’s share of x', selectWrap(xA)),
        control('an-ya', 'Alice’s share of y', selectWrap(yA)),
        control('an-xb', 'Bob’s share of x', selectWrap(xB)),
        control('an-yb', 'Bob’s share of y', selectWrap(yB))),
      h('div', { class: 'action-row' }, run)),
    out,
    threatModel({
      attacker: 'Either party, semi-honest. Alice wants Bob’s choice; Bob wants a second entry.',
      access: 'Alice sees R; Bob sees S and all four masked entries.',
      trusted: 'The Computational Diffie–Hellman problem in ristretto255, SHA-256 as a random oracle, and both parties following the protocol.',
      success: 'Alice learns which entry Bob took, or Bob learns an entry other than his.',
      notShown: 'A malicious party (exhibit 05); the Chou–Orlandi proof’s later corrections (Genç, Iovino and Rial); the symmetric encryption the paper uses for long messages — here each entry is one bit, masked by one bit of its key; OT extension, which makes millions of OTs cheap.',
    }),
  );
  run.click();
}
