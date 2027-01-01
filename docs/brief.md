# Build brief — crypto-lab-gmw-gate

Written 31 December 2026, before the build, by the helper session that built the lab; amended during the build where a source read later corrected it (Fact 1 and acceptance check C — see docs/accuracy-findings.md). No brief for
this lab existed in the 2026-11-23 brief set. It was written from the owner's roadmap line ("Secure
computation by secret-sharing each wire of a circuit (GMW)"; the roadmap notes that Garbled Gate and
SPDZ Forge use other protocols), in the shape of the 2026-11-23 briefs, and it binds the build.
Where the template (`audits/_MASTER-TEMPLATE.md`) and this brief disagree on build, teaching, look
or accessibility, the template wins.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-gmw-gate
- Short name (H1):   GMW Gate
- Subtitle:          XOR-shared wires · AND by 1-out-of-4 OT · Beaver triples · semi-honest
- One-liner:         Browser-based GMW secure two-party computation — every wire XOR-shared, AND gates by a real Chou–Orlandi oblivious transfer on ristretto255 and by Beaver triples side by side, with every share on every wire, rounds and OTs per AND depth, and a malicious Bob who changes Alice's answer while every check she makes stays green
- Concept to teach:  Split every wire of a circuit into two random-looking bits that XOR to the true value. XOR and NOT cost nothing; each AND needs one oblivious transfer (or one precomputed Beaver triple), and each layer of ANDs costs a round trip. Neither party's view says anything beyond the output — but only while both follow the protocol: semi-honest GMW has no way to notice a party that lies.
- Primitives/spec:   Goldreich, Micali and Wigderson, STOC 1987 (CL10435); Goldreich, Secure Multi-Party Computation, 2002 draft, §2.2 (official URL, no DOI); Beaver, CRYPTO ’91 (CL14915); Chou and Orlandi, LATINCRYPT 2015 (EP2015-0267) on ristretto255 (RFC 9496) with SHA-256 (FIPS 180-4); Even, Goldreich and Lempel, CRYPTO ’82 (CL29763); Yao, FOCS 1982 (CL10139); Nielsen, Nordholt, Orlandi and Burra, CRYPTO 2012 (EP2011-0091) and Bendlin, Damgård, Orlandi and Zakarias, EUROCRYPT 2011 (EP2010-0514) for the MAC-checked comparison; Genç, Iovino and Rial, IPL 2020 (EP2017-0370) for the limits of the OT's proof; Ishai, Kilian, Nissim and Petrank, CRYPTO 2003 (CL14647) for OT extension (named, not built). Library: @noble/curves (ristretto255) and @noble/hashes (SHA-256).
- Level:             advanced (the Challenge is pitched Intermediate)
- Accent (--accent): dark #9ad05f, light-audit palette #4e7a1c. Checked against the hub corpus on 2026-12-31: no lab records either value; the MPC neighbours are Garbled Gate and OT Gate #7c8aff, SPDZ Forge #b45309, Card Trick #ef4444. #4e7a1c carries white text at 5.09:1 and stands 3.65:1 against the top bar #0b1512.
- Favicon emoji:     🔀
- In scope:          see SCOPE
- Non-goals:         see SCOPE

GitHub "About" line (house style, ≤ 350 characters): "Browser-based GMW secure computation — XOR-shared wires, AND gates by real Chou–Orlandi OT on ristretto255 and by Beaver triples side by side, with every share on every wire, rounds and OTs per AND depth, and a malicious Bob who changes Alice's answer while every check she makes stays green".

---

## PRE-FLIGHT (done 2026-12-31, against /tmp/hub)

- No card is titled GMW Gate; `crypto-lab-gmw-gate` is an empty repository.
- Neighbours found in `CATALOG.md` (link them, do not re-teach them):
  - **Garbled Gate** (`crypto-lab-garbled-gate`) — Yao's garbled circuits with a Chou–Orlandi OT for the evaluator's labels: the other classic two-party protocol (constant rounds, one party garbles).
  - **OT Gate** (`crypto-lab-ot-gate`) — oblivious transfer itself (Chou–Orlandi on Edwards25519, IKNP extension, a malicious receiver). This lab uses an OT as a building block and shows only what GMW needs of it.
  - **SPDZ Forge** (`crypto-lab-spdz-forge`) — authenticated (MAC-checked) arithmetic sharing with Beaver multiplication: the malicious-secure answer in the arithmetic setting. Exhibit 05 here shows only the Boolean pairwise-MAC check, and only as a comparison.
  - **Silent Tally** (`crypto-lab-silent-tally`) — additive, Shamir-based aggregation: linear MPC with no multiplication.
  - **Card Trick** (`crypto-lab-card-trick`) — a physical-card AND protocol.
- Playwright port: 4776 (assigned by the owner for this build; pinning it in the catalog registry is the catalog session's step).

---

## FACTS (tests are written from these, never from the implementation)

1. **XOR sharing** (the protocol for passive — semi-honest — parties in the form of Goldreich's *Secure Multi-Party Computation*, 2002 draft, §2.2, Construction 2.2.10; GMW 1987 proved the completeness theorem with a different sharing, see docs/accuracy-findings.md). A wire value v is held as two bits vA, vB with vA ⊕ vB = v. The owner of an input bit x draws a random bit r, sends r to the other party and keeps x ⊕ r. XOR gates: each party XORs its own shares. NOT: exactly one party (Alice here) flips her share.
2. **AND by 1-out-of-4 OT** (Goldreich 2002, Construction 2.2.7). For z = x ∧ y with Alice holding (xA, yA) and Bob (xB, yB): Alice draws a random bit s (her share of z) and offers the table T[i, j] = s ⊕ ((xA ⊕ i) ∧ (yA ⊕ j)) for i, j ∈ {0, 1}; Bob obtains T[xB, yB] by a 1-out-of-4 OT and takes it as his share. Then s ⊕ T[xB, yB] = (xA ⊕ xB) ∧ (yA ⊕ yB). Hand check, all 16 share patterns: recomputed in the unit test by a loop written independently of the protocol code.
3. **Chou–Orlandi random OT** (LATINCRYPT 2015, §2.1, read in the owner's copy EP2015-0267): setup once — the sender draws y, sends S = yB and keeps T = yS; for each OT the receiver with choice c ∈ [n] draws x and sends R = cS + xB; the sender derives k_j = H(S, R, yR − jT) for every j ∈ [n], the receiver k_R = H(S, R, xS). Lemma 1: R is uniform whatever c, so a sender — even unbounded — learns nothing about c. The lab's H is SHA-256 over an exact encoding (below); it encrypts each one-bit table entry with the low bit of its key, a one-time pad (the paper's §2.2 uses a symmetric cipher; simplified here and said so). The proceedings version's UC claim was withdrawn by the authors (§1.1 of the revised paper), after Genç, Iovino and Rial's note; the page uses the OT only against semi-honest parties.
4. **Group and KATs.** ristretto255 (RFC 9496): the sixteen encodings of 0·B … 15·B in Appendix A.1 must match byte for byte; every encoding in Appendix A.2 must be rejected by decoding; decoded points are checked to be non-identity before use.
5. **SHA-256** (FIPS 180-4): the two-block message "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" gives 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1, and one million "a" gives cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0 (FIPS 180-2 Appendix B examples; both exceed one block). Cross-checked against node:crypto.
6. **Beaver triples** (CRYPTO ’91): a random shared triple u, v, w = u ∧ v, prepared in advance. To multiply x and y, open d = x ⊕ u and e = y ⊕ v (each party sends its shares of d and e) and set z = w ⊕ (d ∧ v) ⊕ (e ∧ u) ⊕ (d ∧ e), the public term d ∧ e added by Alice alone. Beaver: "the cost of using an entry is one round of open communication". Here each triple is made from two 1-out-of-2 Chou–Orlandi OTs (one per cross term uA·vB and uB·vA).
7. **Rounds and OTs** (counted from the real transcript, one flow = messages that can be sent at once). OT-based, with one sender setup per run: input shares and the sender's S in flow 1; each AND layer two flows (R, then the encrypted table); output shares one flow: 2d + 2 flows for AND depth d ≥ 1, one 1-out-of-4 OT per AND gate. Beaver: offline 3 flows (both senders' S, the Rs, the encrypted pairs) and two 1-out-of-2 OTs per AND gate; online 1 flow for inputs, 1 per AND layer, 1 for outputs: d + 2. Brief author's hand values: 4-bit comparison and 4-bit adder, 4 ANDs, depth 4 → 10 flows and 4 OTs against 3 + 6 flows and 8 OTs; 4-bit equality tree, 3 ANDs, depth 2 → 6 flows and 3 OTs against 3 + 4 flows and 6 OTs.
8. **Circuits.** Comparison (Yao's millionaires, a > b): c1 = a0 ⊕ (a0 ∧ b0); for i = 1..3, c(i+1) = ai ⊕ ((ai ⊕ ci) ∧ (bi ⊕ ci)); output c4. (Check by cases: if ai = bi the carry passes; if they differ ai wins.) Adder: ripple carry with one AND per bit, c(i+1) = ci ⊕ ((ai ⊕ ci) ∧ (bi ⊕ ci)), si = ai ⊕ bi ⊕ ci, s4 = c4. Equality: ni = NOT(ai ⊕ bi), eq = (n0 ∧ n1) ∧ (n2 ∧ n3). Each is checked against plain integer arithmetic for all 256 input pairs.
9. **Views** (the privacy claim, GMW's "privacy constraint" for passive adversaries). For Alice's view: fix Alice's coins; for each b′ with f(a, b′) = f(a, b), choose Bob's input-share masks unchanged and each OT scalar x′ = x + (c − c′)·y mod ℓ, so that c′S + x′B = R. Rerunning gives a view of Alice's that is byte-identical. Hand count for the comparison with a = 11, b = 6: the eleven values b′ = 0…10 give output 1. For Bob's view with alternative a′: keep Alice's y and input masks, choose her AND shares s′ so the entry Bob decrypts is unchanged; Bob's view is then identical in everything he can decrypt; the three table entries he cannot open may differ, under keys he cannot compute (CDH in ristretto255) — the page says this is where the guarantee becomes computational. For a = 11, b = 6: the nine values a′ = 7…15 give output 1.
10. **Pairwise MACs on bits** (TinyOT, §1; BDOZ): the key holder has a global Δ and a local key K per bit; the MAC holder has M = K ⊕ x·Δ. MACs and keys add under XOR, so XOR gates and Beaver's formula carry them. Opening a share sends (x, M); the receiver checks M = K ⊕ x·Δ. Flipping x without knowing Δ fails the check (Δ is drawn nonzero, so always; guessing Δ succeeds with probability 2^−64). TinyOT's own motivation: in a semi-honest OT-based protocol "any of the two parties could replace values on any of the internal wires".
11. **The adder and "an output no input explains".** If Bob XORs 1 into his share of s4, Alice outputs (a + b) ⊕ 16. Since 0 ≤ b ≤ 15, a + b′ ranges over a … a + 15 for every b′; (a + b) ⊕ 16 is either a + b + 16 ≥ a + 16 or a + b − 16 < a, so no input Bob could have used explains it. Hand example: a = 9, b = 5: Alice outputs 30 instead of 14.

---

## SCOPE

Exhibits, in order:

1. **Shares on every wire** — choose the comparison, the adder or the equality circuit and both inputs; run OT-based GMW; every wire's two shares, their XOR and the plain value, grouped and stepped by AND layer.
2. **An AND gate by oblivious transfer** — the four share bits; Alice's table; one real 1-out-of-4 Chou–Orlandi OT (S, R, the four keys and pads, the four ciphertexts); Bob opens his one entry; the product checks; and for every other choice the x′ that makes the same R (Lemma 1, computed).
3. **Beaver triples, side by side** — the same circuits by OT and by Beaver triples made from OTs: outputs, OTs and flows offline and online, against AND count and depth; one Beaver multiplication opened up.
4. **What each party sees** — Alice's or Bob's view, rerun for all sixteen inputs of the other party: identical wherever the output is the same.
5. **A party that lies** — the negative-claim fixture: Bob flips a share; every check Alice makes passes and her output is wrong. The same deviation against the MAC-checked comparison protocol aborts.
6. **Challenge** — play Bob; make Alice accept a sum no input of yours explains, against semi-honest GMW, a MAC check that skips the output, and the MAC-checked protocol.

Non-goals (a one-line note on the page and in the README): more than two parties (n-party GMW); malicious security by the GMW compiler (zero-knowledge proofs of correct behaviour) or by a real TinyOT/SPDZ offline phase — the MAC-checked comparison takes authenticated triples from a trusted dealer; OT extension (IKNP) — every OT here is a public-key OT; the Chou–Orlandi OT's full encryption layer and its composable-security debate; garbled circuits (Garbled Gate); arithmetic circuits (SPDZ Forge); real networks.

---

## SECURITY / CORRECTNESS INVARIANTS

1. Every OT is a real Chou–Orlandi OT on ristretto255 via @noble/curves; no OT result is simulated or read from the other party's state. Decoding rejects non-canonical and identity encodings.
2. Alice and Bob are separate state machines; each acts only on its own state and the messages delivered to it. The page's omniscient table is built after the run from both parties' states and is labelled as such.
3. Every displayed output is computed from the two parties' shares and compared with plain evaluation done separately.
4. Rounds and OTs are counted from the transcript the run produced, not from a formula.
5. The UI draws randomness from crypto.getRandomValues; tests inject seeded bytes. A test pins the default.
6. The MAC-checked comparison is never the default and never called "GMW"; it is labelled as a trusted-dealer stand-in.

If an invariant conflicts with a feature, the invariant wins.

## EXACT ENCODINGS

- Scalars: 64 bytes from the RNG, read little-endian, reduced mod ℓ (RFC 9496's group order), redrawn if zero.
- Points: 32-byte ristretto255 encodings (RFC 9496 §4.3.2).
- OT key: SHA-256( ASCII "crypto-lab-gmw-gate/OT/v1" ‖ 0x00 ‖ session byte ‖ OT index (2 bytes, big-endian) ‖ S ‖ R ‖ P ), P the 32-byte encoding of yR − jT (sender) or xS (receiver). The session byte separates the runs of one page (0x01 the AND-gate OTs, 0x02 and 0x03 the two triple OT directions).
- Pad: the low bit of the key's first byte; ciphertext = entry ⊕ pad, one bit.
- MACs: 64-bit words as 16 hex digits; Δ drawn nonzero.

## EDGE CASES (each fails closed and says why)

- An input outside 0–15 or not a whole number: refused, nothing runs.
- A received point that does not decode, or decodes to the identity: the receiving party aborts, naming the check.
- An OT choice outside [n]: refused.
- A MAC that does not verify: the protocol aborts at that opening, naming the wire.
- Challenge: a malformed deviation, an unknown wire, a second run, a malformed answer: the game stops (sticky).

## EXTENSION SEAMS (shape now, do not build)

- n parties: every AND gate becomes a pairwise OT for each ordered pair (`// [extension] point` in the protocol).
- OT extension: the base-OT interface takes a batch, so IKNP could sit behind it.
- A real offline phase for authenticated triples.

---

## ACCEPTANCE CHECKS (expected values from the facts above, not from the implementation)

A. RFC 9496 A.1 (16 encodings) and A.2 (all invalid encodings rejected); SHA-256 two vectors above plus node:crypto agreement.
B. The AND table: all 16 share patterns give shares XORing to (xA ⊕ xB) ∧ (yA ⊕ yB); for every choice c, the receiver's key equals k_c and no other; Lemma 1 computed for every c′.
C. All three circuits equal plain arithmetic on all 256 input pairs; in both OT and Beaver modes, 48 seeded input pairs per circuit give the right output and recombine on every wire (a protocol run is about 20 ms, so all 256 × 3 × 2 runs would put half a minute into the unit suite).
D. Flows and OTs equal Fact 7's hand values for all three circuits; the claims suite recomputes the depth from the published circuit with its own code.
E. Views: Fact 9's counts (11 and 9) and byte-identity of Alice's view for all eleven; for Bob, identity of everything he decrypts.
F. MAC-checked protocol: honest runs output the plain result; any single flipped share reaching an opening aborts; the output-unchecked variant accepts a flipped output share.
G. Challenge: the worked program (flip s4, report Alice's output) wins 1, 1, 0 on semi-honest, output-unchecked and authenticated; the honest control never wins; replayed page games give the Python kit the same answers.
H. Fail-closed named tests: every EDGE CASE.

Mutations that must be killed (scripts/mutate.mjs and mutations/check-student-challenge.mjs): the receiver ignores its choice when making R; the sender's key uses yR + jT; the AND table drops Alice's share of one input; NOT flipped by both parties; Bob's XOR gate skips his share; a Beaver triple's cross term missing; Beaver's d ∧ e term missing; a flow counted without its dependency; the view solver's sign; a point check accepting the identity; the MAC check skipped; the negative-claim text removed; a fixture check switched off; a display off by one; an a11y token degraded; and, in the Challenge, an inverted scorer, the "no input explains it" rule dropped, the MAC check skipped, the output check applied in the wrong exercise, flips ignored, sticky failure forgotten, answer validation loosened, a second run allowed, the random draw changed.

---

## NEGATIVE CLAIM (§4.1d)

Claim, scoped to the construction on the page: **"GMW as built here is secure against semi-honest parties only. If Bob deviates — here he flips his share of one output wire — Alice outputs a wrong sum, and every check her side of the protocol makes passes: nothing in semi-honest GMW can notice."**

Evidence fixture: exhibit 05, the 4-bit adder, Alice 9, Bob 5, semi-honest GMW, "Bob flips his share of s4". Alice's checks — the circuit is the agreed one, every input share is a bit, every OT point decodes and is not the identity, every OT message belongs to a gate of the current layer and arrives once, every output share is a bit, every flow arrives in order — are all enforced and green; she outputs 30 instead of 14, a value no input of Bob's explains. Verdict: `EVERY CHECK PASSED — AND ALICE'S ANSWER IS WRONG`. The limitation is shown beside it. The same deviation against the MAC-checked comparison aborts.

Bite: deleting the negative-claim text fails assertion 3; switching a fixture check off fails assertion 2.

---

## CARD METADATA (for the catalog session; do not edit the catalog)

Title: GMW Gate. Kicker: Secure MPC. Categories: PROTOCOLS, MPC & THRESHOLD. Level: advanced. Chips (only what the source implements): GMW, Oblivious transfer, Beaver triples, ristretto255. Accent #9ad05f.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
