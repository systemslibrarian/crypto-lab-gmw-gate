# Challenge: play a malicious Bob

The Challenge tab and the Python kit run the same game. Alice holds a secret
a and you, Bob, hold b, both from 0 to 15. Together you compute a + b with a
4-bit ripple-carry adder, every wire split into two XOR shares. You may lie:
flip any of your shares as you compute it. Make Alice accept a sum that no
input of yours could have produced.

## Game contract

- **One game.** The page draws one random byte with one
  `crypto.getRandomValues` call, the kit with one `secrets.token_bytes` call:
  a is its high half, b its low half. The protocols then draw their own fresh
  randomness (OT scalars and share bits on the page; share bits, keys and
  MAC keys in both).
- **Exercises.** `semi-honest` — GMW with every AND gate a real 1-out-of-4
  Chou–Orlandi OT on ristretto255; Alice checks only that what you send is
  well formed. `output-unchecked` — every share carries a 64-bit MAC from a
  trusted dealer and Alice checks it at every AND opening, but opens the
  output without checking. `authenticated` — MACs checked at every opening,
  the output included.
- **One run.** `oracle.run({"flip": [wire ids], "tag": "16 hex digits"})`,
  both keys optional. Each listed wire has your share XORed with 1 as you
  obtain it; the flipped share is used for everything after (later gates, OT
  choices, openings, the output you send). The tag is XORed into the MAC of
  each flipped share — your guess at Alice's MAC key Δ_A. Wires: a0–a3,
  b0–b3, s0–s4, c1–c3, t1–t3, u1–u3, v1–v3.
- **The view.** `b`, `wires` (your share of every wire), `aliceOutputShares`
  and `sentOutputShares` (s0 to s4, low bit first; `None` when Alice aborted
  before the output), `aborted`, `abortReason`, `exercise`, `macs`,
  `outputChecked`.
- **Answer.** `{"s": int}` from 0 to 31: the sum Alice output. You win when
  she did not abort, `s` is her output, and no b′ from 0 to 15 gives
  a + b′ = s.
- **Fail-closed.** A second run, a malformed deviation (an unknown wire, a
  repeated wire, a bad tag, an extra key), an answer before the run, a
  malformed answer, an exception or a time-out (4 seconds per game) stops the
  batch, and the batch gives no success rate.

The page runs the real protocols; the kit runs the same share arithmetic with
an ideal OT (Bob simply receives the entry he chooses) and the same MACs.
`python/fixtures/cases.json` replays nine of the page's own games through the
kit's programs.

## Predictions derived before implementation

- Flipping your share of s4 changes Alice's output to (a + b) ⊕ 16: 16 more
  than a + b if a + b < 16, else 16 less. Since a + b′ ranges over a … a + 15,
  neither is a + b′ for any b′ (brief, Fact 11).
- `semi-honest`: nothing checks a share's value. The worked program wins
  every game: success 1.
- `output-unchecked`: s4 is never opened at an AND gate, only at the output,
  which is unchecked. Success 1.
- `authenticated`: the flipped share of s4 no longer matches its MAC
  M = K ⊕ x·Δ_A (Δ_A is drawn nonzero), so Alice aborts. Success 0; with a
  guessed tag, one game in 2^64.
- **Worked program** (flip s4, report Alice's output) reaches 1, 1, 0.
  **Control** (follow the protocol) reaches 0 everywhere: the honest sum is
  explained by your own b.

The unit suite plays both programs through the real protocols; the Python
suite runs them through the separate-process runner.

## Negative controls and interpretation

- A broken rule ends the run and is never counted as a loss.
- Choosing a different input is not an attack — every protocol allows it, and
  it only ever gives sums some b′ explains. The win condition excludes it.
- A win in `semi-honest` is not a bug in GMW: the protocol is built for
  semi-honest parties, and exhibit 05 states the limit. A win in
  `output-unchecked` is a bug — one missing check.
- These results concern a 4-bit adder and 64-bit MACs.

## Further reading

- **The protocol.** Goldreich, Micali and Wigderson, “How to play ANY mental game,” STOC 1987. [doi:10.1145/28395.28420](https://doi.org/10.1145/28395.28420)
- **The protocol as run here.** Goldreich, “Secure Multi-Party Computation,” final draft, 2002, §2.2. https://www.wisdom.weizmann.ac.il/~oded/PSX/prot.pdf (no DOI)
- **The millionaires' problem.** Yao, “Protocols for secure computations,” FOCS 1982. [doi:10.1109/SFCS.1982.38](https://doi.org/10.1109/SFCS.1982.38)
- **One-out-of-two oblivious transfer.** Even, Goldreich and Lempel, “A randomized protocol for signing contracts,” CACM 1985. [doi:10.1145/3812.3818](https://doi.org/10.1145/3812.3818)
- **The OT computed here.** Chou and Orlandi, “The Simplest Protocol for Oblivious Transfer,” LATINCRYPT 2015. [doi:10.1007/978-3-319-22174-8_3](https://doi.org/10.1007/978-3-319-22174-8_3)
- **The OT's proof, revisited.** Genç, Iovino and Rial, IPL 2020. [doi:10.1016/j.ipl.2020.105975](https://doi.org/10.1016/j.ipl.2020.105975)
- **Multiplication triples.** Beaver, “Efficient Multiparty Protocols Using Circuit Randomization,” CRYPTO ’91. [doi:10.1007/3-540-46766-1_34](https://doi.org/10.1007/3-540-46766-1_34)
- **OT extension.** Ishai, Kilian, Nissim and Petrank, “Extending Oblivious Transfers Efficiently,” CRYPTO 2003. [doi:10.1007/978-3-540-45146-4_9](https://doi.org/10.1007/978-3-540-45146-4_9)
- **MACs on every bit.** Nielsen, Nordholt, Orlandi and Burra, “A New Approach to Practical Active-Secure Two-Party Computation,” CRYPTO 2012. [doi:10.1007/978-3-642-32009-5_40](https://doi.org/10.1007/978-3-642-32009-5_40)
