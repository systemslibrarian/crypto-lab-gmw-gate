# GMW Gate

**XOR-shared wires · AND by 1-out-of-4 OT · Beaver triples · semi-honest**

Browser-based GMW secure computation — XOR-shared wires, AND gates by real Chou–Orlandi OT on ristretto255 and by Beaver triples side by side, with every share on every wire, rounds and OTs per AND depth, and a malicious Bob who changes Alice's answer while every check she makes stays green

## What It Is

Alice and Bob each hold a secret and want one answer computed from both — who is richer, the sum, whether they are equal — without showing each other their secrets. The GMW protocol, named for Goldreich, Micali and Wigderson (STOC 1987) and run here in the form Goldreich later wrote down (his 2002 draft *Secure Multi-Party Computation*, §2.2), writes the computation as a Boolean circuit and splits every wire into two bits, one held by each party, whose XOR is the true value. XOR and NOT gates are free: each party works on its own bits. Every AND gate needs one 1-out-of-4 oblivious transfer: Alice prepares the answer for every pair of shares Bob might hold, and Bob takes exactly one without Alice learning which. Beaver's multiplication triples (CRYPTO ’91) move that work before the inputs exist.

What is real: every oblivious transfer is Chou and Orlandi's "simplest" OT (LATINCRYPT 2015) computed in the page on the ristretto255 group (RFC 9496) with SHA-256, via @noble/curves and @noble/hashes; every share is drawn with `crypto.getRandomValues`; Alice and Bob are separate state machines that only see their own state and the messages delivered to them; flow and OT counts come from the real transcript. What is simplified: each one-bit OT entry is masked with one bit of its key (the paper uses a cipher); there are two parties and no network; the MAC-checked comparison in exhibit 05 takes its authenticated triples from a trusted dealer. The security model is **semi-honest** — both parties follow the protocol and only look — and exhibit 05 shows what that leaves out. **Not production software — a teaching demo.** Nothing here is constant-time.

## Exhibits

1. **Shares on every wire** — choose the millionaires' comparison (a > b), a 4-bit adder or an equality test, and both 4-bit inputs; a worked example first — one local XOR and one AND from the run, each recombined — then every wire's two shares, their XOR and the value in the clear, stepped by AND layer. Plain evaluation (all 256 input pairs) and sampled protocol runs (48 pairs per circuit) are labelled as separate evidence.
2. **An AND gate by oblivious transfer** — pick four share bits; Alice's four-entry table, one real 1-out-of-4 Chou–Orlandi OT (S, R, the four keys, pads and ciphertexts), Bob opening exactly one entry, and for every other choice the scalar that gives the same R (the paper's Lemma 1).
3. **Beaver triples, side by side** — all three circuits by OT and by Beaver triples made from two 1-out-of-2 OTs each: outputs, OTs and flows before and with the inputs, against AND count and depth, with flow, round and AND depth defined beside the table (a flow may carry messages both ways; "round" is used for a round trip and for one simultaneous exchange, so the table counts flows), and one Beaver multiplication opened up.
4. **What each party sees** — Alice's or Bob's view, rerun for all sixteen inputs of the other party: byte-identical for Alice wherever the output is the same; identical in everything Bob can decrypt. Each input is labelled output-compatible (a coupled rerun) or ruled out by the output, and the page says a coupled rerun is a witness, not the proof: the security statement is about distributions — identical for Alice's view, computationally indistinguishable for Bob's.
5. **A party that lies** — the negative claim: Bob flips one of his shares, every check Alice makes passes, and she outputs a wrong sum. The same lie against a MAC-checked comparison protocol aborts. That comparison is labelled as what it is: a trusted dealer in place of preprocessing, a 2⁻⁶⁴ authentication error per guess, and not a full actively secure protocol.
6. **Challenge** — `def forge(oracle) -> dict:` in Python: play a malicious Bob against semi-honest GMW, a MAC check that skips the output, and the fully MAC-checked protocol.

## When to Use It

- To see what "secret-sharing every wire" means, bit by bit, and why AND costs communication when XOR does not.
- To see an oblivious transfer do its one job inside a larger protocol, and to count what it costs per layer of AND gates.
- To see what semi-honest privacy means — a view that is the same for every input with the same output — by rerunning the protocol.
- **Do NOT** read semi-honest GMW as protecting against a party that lies: exhibit 05 and the Challenge.
- **Do NOT** use this code for anything real: no constant-time arithmetic, no OT extension, no network security.

## Live Demo

https://systemslibrarian.github.io/crypto-lab-gmw-gate/

Run each circuit on your own inputs, open one AND gate's oblivious transfer, compare the two ways of paying for AND gates, rerun the protocol for every input of the other party, and make Bob lie.

## What Can Go Wrong

Semi-honest GMW checks only that what arrives is well formed. A party that flips one of its shares sends a perfectly well-formed bit, so the other party computes, and outputs, a wrong answer without any check failing — here Alice outputs 30 for 9 + 5. Stopping that needs authenticated shares (a MAC on every bit, as in TinyOT), GMW's own compiler (zero-knowledge proofs of correct behaviour), or both parties auditing each other some other way; all cost much more than the protocol shown. A MAC check left off even one opening — the output, in the Challenge's second exercise — lets the same lie through. Reusing a Beaver triple, or a Chou–Orlandi sender secret across sessions without the session and index in the key hash, would leak.

## Real-World Usage

- Chou and Orlandi (2015) built their OT to seed OT extension, which turns a few public-key OTs into as many as a circuit needs using symmetric cryptography only (Ishai, Kilian, Nissim and Petrank, 2003); their paper estimates the saving when their OT supplies the base OTs of a later extension protocol.
- Nielsen, Nordholt, Orlandi and Burra (2012) put a MAC on every bit of an OT-based two-party protocol to make it secure against a party that lies, and reported evaluating more than 20,000 Boolean gates per second.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-gmw-gate/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first, port 4776)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 44 tests in 6 files** — RFC 9496 Appendix A.1 (all sixteen multiples of the generator, by multiplication and by addition) and A.2 (all 29 invalid encodings rejected); SHA-256 against the FIPS 180-2 two-block and one-million-a vectors and node:crypto; the OT key encoding rebuilt with node:crypto; Chou–Orlandi for n = 2 and 4, where the receiver's key is k_c and no other, and Lemma 1; the three circuits against integer arithmetic on all 256 input pairs; the AND table on all 16 share patterns; GMW by OT and by Beaver triples on 48 input pairs per circuit, every wire recombining; every Beaver triple; flows and OTs per AND depth against the hand values; both parties' views; the MAC comparison; the negative claim; the Challenge game, its fail-closed paths and its shared fixtures; the reading list; the default randomness.
- **Native Python kit: 15 tests** — the same game with an ideal OT, nine of the page's real games replayed through the kit's programs, the worked program and control, an oracle that offers `run` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command. Passes on Python 3.13 and 3.14.
- **Claims suite (Playwright): 23 tests** — eight displayed-claim tests that re-derive the page from the evidence each exhibit publishes (every circuit re-evaluated from its published gates with the test's own evaluator; every OT point and key recomputed with the group from @noble/curves and SHA-256 from node:crypto over the encoding written out in the test; AND depth recomputed from the gates against the flow counts; the same-output inputs counted independently; the negative-claim fixture's output shares recombined by the test, plus retirement and the no-op guard; and the three review checks of 2027-01-01: every view row's compatible/ruled-out label against the test's own evaluator, the flow/round definitions and the MAC comparison's scope, and the worked XOR and AND re-derived from the published shares), the reading section, and the Challenge's identity, exact runs (1, 1, 0), fail-closed paths, lifecycle, sharing and accessibility states.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build; **8 more** on the runner pin and the publish request.
- **Mutation ledgers: 36 of 36 killed** — 23 in `scripts/mutate.mjs` (an OT receiver that ignores its choice, a sender key with the wrong sign, an AND table missing a share, NOT applied twice, a skipped XOR share, a triple missing a cross term, Beaver without d ∧ e, a flow counted without its dependency, the view solver's sign, the identity accepted, the MAC check skipped, the wrong OT key, an input owner that keeps x, a carry that is not a carry, a wrong output shown, both §4.1d bites, an accessibility bite, and five from the review: a status label that ignores the output, the witness-not-proof note hidden, the MAC comparison's scope hidden, a worked XOR recombined wrongly, the flow and round definitions dropped) and 13 in `mutations/check-student-challenge.mjs` (inverted scorer, the no-input-explains-it rule, the output MAC check, the check in the wrong exercise, flips ignored, output shares swapped, sticky failure, any answer, a second run, an answer first, unknown and repeated wires, the random draw). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **KATs:** `src/ot/rfc9496-vectors.json` (RFC 9496 Appendix A.1 and A.2, extracted verbatim from the RFC Editor's text).

## Exact encodings

- Scalars: 64 random bytes read little-endian and reduced mod ℓ (RFC 9496), redrawn if zero. Points: 32-byte ristretto255 encodings; every received point is decoded (RFC 9496 §4.3.1) and refused if non-canonical or the identity.
- OT key: SHA-256(ASCII `crypto-lab-gmw-gate/OT/v1` ‖ 0x00 ‖ session byte ‖ OT index, 2 bytes big-endian ‖ S ‖ R ‖ P), with P = y·R − j·T on the sender's side and x·S on the receiver's. Session 0x01 is the AND-gate OTs, 0x02 and 0x03 the two triple directions. Each one-bit entry is XORed with the low bit of the first key byte.
- The circuit hash Alice checks: SHA-256 of the gate list written as `id=OP(in,in)` (inputs with `:owner bit`), joined by `;`, then `|out:` and the output wires.
- MACs: 64-bit words; Δ drawn nonzero; M = K ⊕ x·Δ.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> GMW as built here is secure against semi-honest parties only. If Bob deviates — here he flips his share of one output wire — Alice outputs a wrong sum, and every check her side of the protocol makes passes: nothing in semi-honest GMW can notice.

Evidence fixture (exhibit 05, the default): the 4-bit adder, Alice 9, Bob 5, Bob flips his share of s4. Alice's five checks — the circuit hash matches, Bob's input shares are bits, every OT point decodes and is not the identity, exactly one OT choice per AND gate, Bob's output shares are bits — are all enforced and pass; she outputs 30 where the honest sum is 14, and no input of Bob's gives 30 — **EVERY CHECK PASSED — AND ALICE'S ANSWER IS WRONG**. Against the MAC-checked comparison the same lie aborts at the output.

The review of 2027-01-01 and what changed: [docs/review-2027-01-01.md](docs/review-2027-01-01.md).

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md), the accuracy review in [docs/accuracy-findings.md](docs/accuracy-findings.md), and the DOI checks in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Everything runs on the main thread. One run of a 4-AND circuit is about 20 ms (each OT is a handful of ristretto255 scalar multiplications); exhibit 04's sixteen reruns take a few hundred milliseconds.

## Non-goals

More than two parties; malicious security by GMW's compiler or by a real TinyOT/SPDZ offline phase; OT extension; the Chou–Orlandi paper's encryption layer and the debate over its composable security; garbled circuits (Garbled Gate); arithmetic circuits (SPDZ Forge); real networks.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **The protocol.** O. Goldreich, S. Micali and A. Wigderson, “How to play ANY mental game,” Proceedings of the 19th Annual ACM Symposium on Theory of Computing (STOC ’87), 1987, pp. 218–229. [doi:10.1145/28395.28420](https://doi.org/10.1145/28395.28420). Shares on every wire: The completeness theorem: any function can be computed privately against any number of passive (semi-honest) parties. The extended abstract splits every variable into pieces, one per party, and multiplies pieces with an oblivious transfer; the XOR-share form run here is the one Goldreich later wrote down. A party that lies: Defines the passive adversary, who follows the prescribed program, against the malicious one, who may deviate; the protocol run here is the one for passive adversaries.
- **The protocol as run here.** Oded Goldreich, “Secure Multi-Party Computation,” final (incomplete) draft, version 1.4, 27 October 2002, §2.2. [the author’s copy (PDF)](https://www.wisdom.weizmann.ac.il/~oded/PSX/prot.pdf). Shares on every wire: The protocol exactly as this lab runs it: every wire split into two bits over GF(2), addition gates local (Construction 2.2.10), and each multiplication gate a 1-out-of-4 OT of the four entries c1 + (a1 + i)(b1 + j) (Construction 2.2.7). What each party sees: Privacy in the semi-honest model is defined by simulation: a party’s view must be producible from its own input and output alone. This exhibit illustrates the idea with coupled reruns, one for every input with the same output — a witness of the coupling, not a simulator or a proof. Challenge: The game’s first exercise is the semi-honest protocol against a party that deviates, outside the model the protocol was built for.
- **The millionaires’ problem.** Andrew C. Yao, “Protocols for secure computations,” 23rd Annual Symposium on Foundations of Computer Science (FOCS 1982), 1982, pp. 160–164. [doi:10.1109/SFCS.1982.38](https://doi.org/10.1109/SFCS.1982.38). Shares on every wire: Opens with the millionaires’ problem — two people learning who is richer without revealing their wealth — the comparison circuit this exhibit runs.
- **One-out-of-two oblivious transfer.** Shimon Even, Oded Goldreich and Abraham Lempel, “A randomized protocol for signing contracts,” Communications of the ACM 28(6), 1985, pp. 637–647. [doi:10.1145/3812.3818](https://doi.org/10.1145/3812.3818). An AND gate by oblivious transfer: The one-out-of-two oblivious transfer, implemented from any public-key cryptosystem: the sender offers two messages and the receiver reads one while the sender cannot tell which. An AND gate needs the 1-out-of-4 form.
- **The OT computed here.** Tung Chou and Claudio Orlandi, “The Simplest Protocol for Oblivious Transfer,” Progress in Cryptology — LATINCRYPT 2015, LNCS, 2015, pp. 40–58. [doi:10.1007/978-3-319-22174-8_3](https://doi.org/10.1007/978-3-319-22174-8_3). An AND gate by oblivious transfer: The OT this lab computes: the sender sends S = yB once, the receiver sends R = cS + xB, and the sender hashes y(R − jS) for every j. Lemma 1 shows R is independent of the choice — the table of equal points in this exhibit. Beaver triples, side by side: The same OT, used in its 1-out-of-2 form to make each Beaver triple’s two cross terms. What each party sees: Lemma 1 (a receiver’s message is independent of its choice) is what makes Alice’s view identical; Bob’s view relies on the Diffie–Hellman assumption in the group.
- **The OT’s proof, revisited.** Ziya Alper Genç, Vincenzo Iovino and Alfredo Rial, “‘The simplest protocol for oblivious transfer’ revisited,” Information Processing Letters 161, 2020, article 105975. [doi:10.1016/j.ipl.2020.105975](https://doi.org/10.1016/j.ipl.2020.105975). An AND gate by oblivious transfer: Points out a flaw in the proceedings version’s proof of composable security for a corrupted sender; the revised paper withdrew that claim. The lab uses the OT only between semi-honest parties.
- **Multiplication triples.** Donald Beaver, “Efficient Multiparty Protocols Using Circuit Randomization,” Advances in Cryptology — CRYPTO ’91, LNCS, 1992, pp. 420–432. [doi:10.1007/3-540-46766-1_34](https://doi.org/10.1007/3-540-46766-1_34). Beaver triples, side by side: Circuit randomization: precompute random products before the inputs exist, then each multiplication costs one round of opening two masked values. The triples here are made from two oblivious transfers each.
- **OT extension.** Yuval Ishai, Joe Kilian, Kobbi Nissim and Erez Petrank, “Extending Oblivious Transfers Efficiently,” Advances in Cryptology — CRYPTO 2003, LNCS 2729, 2003, pp. 145–161. [doi:10.1007/978-3-540-45146-4_9](https://doi.org/10.1007/978-3-540-45146-4_9). Beaver triples, side by side: OT extension: a few public-key OTs turned into as many OTs as a circuit needs using only symmetric cryptography — how real GMW systems pay for an OT per AND gate. Not built here; every OT on this page is a public-key OT.
- **MACs on every bit.** Jesper Buus Nielsen, Peter Sebastian Nordholt, Claudio Orlandi and Sai Sheshank Burra, “A New Approach to Practical Active-Secure Two-Party Computation,” Advances in Cryptology — CRYPTO 2012, LNCS 7417, 2012, pp. 681–700. [doi:10.1007/978-3-642-32009-5_40](https://doi.org/10.1007/978-3-642-32009-5_40). A party that lies: Notes that in an OT-based semi-honest protocol either party could replace the value on any internal wire, and puts a MAC M = K ⊕ xΔ on every bit — the comparison protocol in this exhibit, with a dealer in place of their OT-based setup. Challenge: The MACs on bits the second and third exercises use: a flipped bit no longer matches its MAC unless the global key is guessed.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Garbled Gate](https://systemslibrarian.github.io/crypto-lab-garbled-gate/)
- [OT Gate](https://systemslibrarian.github.io/crypto-lab-ot-gate/)
- [SPDZ Forge](https://systemslibrarian.github.io/crypto-lab-spdz-forge/)
- [Silent Tally](https://systemslibrarian.github.io/crypto-lab-silent-tally/)
- [Card Trick](https://systemslibrarian.github.io/crypto-lab-card-trick/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You are Bob, and you may lie; your Python `forge(oracle)` calls `oracle.run({"flip": [...], "tag": "..."})` once and returns `{"s": int}`, the sum Alice output. You win when she did not abort, your answer is her output, and no b from 0 to 15 explains it.

- **Semi-honest GMW:** flip your share of s4 — success 1.
- **MACs on every opening except the output:** the same flip is never checked — success 1.
- **MACs on every opening:** the flip fails its MAC — success 0 (a guessed tag is right once in 2^64).

Download `gmw-gate-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The kit runs the same share arithmetic with an ideal OT; the page runs real ones. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
