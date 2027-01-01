# Accuracy findings — GMW Gate

Checked 2026-12-31 by the build session, against the sources in `src/reading.json`. Sections read are those of the owner's Master Catalog copies unless stated.

| # | Claim on the page or in the brief | Source and section read | Finding | Disposition |
|---|---|---|---|---|
| 1 | "GMW splits every wire into two XOR shares and computes AND with a 1-out-of-4 OT" | GMW STOC 1987 (CL10435), §§2.3, 4.1, 4.2, the passive-adversary protocol, §5 | The extended abstract does **not** use XOR shares: it divides each variable into pieces (permutations in S5, after Barrington) and multiplies pieces with "combined oblivious transfer". The XOR-share form with OT^4_1 is Goldreich's presentation. | Fixed before release: the page says "named for Goldreich, Micali and Wigderson (1987) and run here in the form Goldreich later wrote down"; Goldreich's 2002 draft (§2.2, Constructions 2.2.7 and 2.2.10, read at the author's URL) is cited for the protocol; the brief's Fact 1 is corrected. |
| 2 | The AND table and Bob's index | Goldreich 2002, Construction 2.2.7 | Party 1's entries c1 + (a1 + i)(b1 + j), party 2's index 1 + 2a2 + b2 (1-based). The lab's T[2i + j] = s ⊕ ((xA ⊕ i) ∧ (yA ⊕ j)) with index 2xB + yB is the same, 0-based. | No change. |
| 3 | Chou–Orlandi OT equations, setup reused, Lemma 1 | Chou–Orlandi revised paper (EP2015-0267), §2.1 and Lemma 1 | S = yB, T = yS once; R = cS + xB; k_j = H(S, R, yR − jT); k_R = H(S, R, xS). Lemma 1 as stated. | No change. |
| 4 | "The OT's UC claim was withdrawn" | Chou–Orlandi revised paper §1.1; Genç, Iovino and Rial (EP2017-0370), abstract and §1 | The revised paper says the proceedings' UC claim is incorrect and removed; Genç et al. report a flaw in the proof for sender corruption. | No change. |
| 5 | Beaver: one round per multiplication | Beaver CRYPTO '91 (CL14915), introduction ("one-time tables") | "The cost of using an entry is one round of open communication." | No change. The lab's "flow" is one direction; the count d + 2 is from the transcript. |
| 6 | OT extension described as "a few public-key OTs turned into many with symmetric cryptography" | IKNP 2003 (CL14647), abstract and §1 | Matches; the paper works in the random oracle model. | No change. |
| 7 | MACs M = K ⊕ xΔ; "either party could replace values on any internal wire" | TinyOT (EP2011-0091), §1 | Both statements are in §1 (the paper writes + for XOR). | No change. |
| 8 | "1-out-of-2 OT: Even, Goldreich and Lempel" | EGL CRYPTO '82 extended abstract (CL29763) read; CACM 1985 not in the library | The 1982 abstract defines OT as transfer with probability one half. The one-out-of-two form is attributed to the CACM 1985 paper by Chou–Orlandi (related work) and by GMW §4.1, both read. | The CACM 1985 paper is cited (Crossref-verified), its note limited to what those two sources say. Reported: not read directly. |
| 9 | Yao: the millionaires' problem | Yao FOCS 1982 (CL10139), §1 | "Two millionaires wish to know who is richer"; his f is 1 if x1 < x2. The lab computes a > b, the same question from Alice's side. | No change. |
| 10 | Real-World Usage lines | Chou–Orlandi §1 (base OTs for OT extension); TinyOT abstract (20,000 gates per second) | Both stated by the sources. An earlier draft line about "many production frameworks" had no source read and was removed. | Fixed before release. |

Not checked: Goldreich's *Foundations of Cryptography* vol. 2 (not in the library; the 2002 draft was read instead); the Chou–Orlandi paper's implementation and timing sections.
