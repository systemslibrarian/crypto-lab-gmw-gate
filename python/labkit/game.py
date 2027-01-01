"""Native mirror of the GMW Gate Challenge: play a malicious Bob, make Alice accept a sum no input explains.

For this classroom game only. The page runs the real protocols (src/challenge/gmw-game.ts):
semi-honest GMW whose AND gates are real Chou-Orlandi oblivious transfers on ristretto255,
and the MAC-checked comparison with a trusted dealer. This kit runs the same share
arithmetic with an IDEAL oblivious transfer -- Bob simply receives the table entry he
chooses -- so the views have the same shape and the same bits. The MACs are the page's:
64-bit keys, M = K xor x*Delta, Delta drawn nonzero. python/fixtures/cases.json replays
the page's own games through the programs here.
"""

import re
import secrets

GAME_BYTES = 1
MASK = (1 << 64) - 1


def _adder():
    gates = [(f"a{i}", "IN", (), ("A", i)) for i in range(4)] + [(f"b{i}", "IN", (), ("B", i)) for i in range(4)]
    gates += [("s0", "XOR", ("a0", "b0"), None), ("c1", "AND", ("a0", "b0"), None)]
    for i in (1, 2, 3):
        carry = "s4" if i == 3 else f"c{i + 1}"
        gates += [
            (f"t{i}", "XOR", (f"a{i}", f"c{i}"), None),
            (f"u{i}", "XOR", (f"b{i}", f"c{i}"), None),
            (f"s{i}", "XOR", (f"a{i}", f"u{i}"), None),
            (f"v{i}", "AND", (f"t{i}", f"u{i}"), None),
            (carry, "XOR", (f"c{i}", f"v{i}"), None),
        ]
    return gates


ADDER = _adder()
WIRES = [g[0] for g in ADDER]
OUTPUTS = ["s0", "s1", "s2", "s3", "s4"]

EXERCISES = {
    "semi-honest": {"macs": False, "checkOutput": False},
    "output-unchecked": {"macs": True, "checkOutput": False},
    "authenticated": {"macs": True, "checkOutput": True},
}

# The same refusal texts as the page (src/challenge/gmw-game.ts).
RUN_MESSAGE = 'run takes one dict, {"flip": [wire ids], "tag": 16 hex digits}, both keys optional; each wire id is one of the keys of "wires" in the view, listed at most once.'
ROUNDS_MESSAGE = "Alice runs the protocol with you once per game."
RETURN_MESSAGE = 'Return {"s": <an integer from 0 to 31>}.'
FIRST_MESSAGE = "Run the protocol first: call oracle.run({...})."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def inputs_of(data):
    return data[0] >> 4, data[0] & 15


def unexplained(a, s):
    """True when no b' from 0 to 15 gives a + b' = s."""
    return s - a < 0 or s - a > 15


def parse_deviation(arg):
    if arg is None or (type(arg) is list and len(arg) == 0):
        return [], None
    if type(arg) is not dict or not set(arg) <= {"flip", "tag"}:
        raise GameError(RUN_MESSAGE)
    flip = arg.get("flip", [])
    if type(flip) is not list or not all(type(w) is str and w in WIRES for w in flip) or len(set(flip)) != len(flip):
        raise GameError(RUN_MESSAGE)
    tag = arg.get("tag")
    if tag is not None and not (type(tag) is str and re.fullmatch(r"[0-9a-f]{16}", tag)):
        raise GameError(RUN_MESSAGE)
    return list(flip), tag


def run_semi_honest(a, b, flips, randbits=secrets.randbits):
    """Semi-honest GMW on the adder; Bob XORs 1 into his share of each flipped wire."""
    A, B = {}, {}

    def put(w, va, vb):
        A[w] = va
        B[w] = vb ^ (1 if w in flips else 0)

    for w, op, ins, meta in ADDER:
        if op == "IN":
            owner, i = meta
            x = ((a if owner == "A" else b) >> i) & 1
            r = randbits(1)
            put(w, x ^ r, r) if owner == "A" else put(w, r, x ^ r)
        elif op == "XOR":
            p, q = ins
            put(w, A[p] ^ A[q], B[p] ^ B[q])
        elif op == "AND":
            p, q = ins
            s = randbits(1)
            table = [s ^ ((A[p] ^ (j >> 1)) & (A[q] ^ (j & 1))) for j in range(4)]
            put(w, s, table[2 * B[p] + B[q]])  # an ideal 1-out-of-4 OT
    alice = [A[w] for w in OUTPUTS]
    bob = [B[w] for w in OUTPUTS]
    out = sum((x ^ y) << i for i, (x, y) in enumerate(zip(alice, bob)))
    return {"wires": dict(B), "aliceOutputShares": alice, "sentOutputShares": bob, "aborted": False, "abortReason": None}, out


def run_authenticated(a, b, flips, tag, check_output, randbits=secrets.randbits):
    """Pairwise MACs on bits with a trusted dealer: M = K xor x*Delta."""
    t = int(tag, 16) if tag else 0

    def nonzero():
        while True:
            d = randbits(64)
            if d:
                return d

    dA, dB = nonzero(), nonzero()

    def deal(xA, xB):
        KA, KB = randbits(64), randbits(64)
        return {"A": (xA, KB ^ (dB if xA else 0), KA), "B": (xB, KA ^ (dA if xB else 0), KB)}

    def xor(p, q):
        return {P: tuple(x ^ y for x, y in zip(p[P], q[P])) for P in "AB"}

    def add_const(p, c):
        if not c:
            return p
        x, m, k = p["A"]
        xb, mb, kb = p["B"]
        return {"A": (x ^ 1, m, k), "B": (xb, mb, kb ^ dB)}

    def scale(p, c):
        return p if c else {"A": (0, 0, 0), "B": (0, 0, 0)}

    wires = {}

    def store(w, p):
        if w in flips:
            x, m, k = p["B"]
            p = {"A": p["A"], "B": (x ^ 1, (m ^ t) & MASK, k)}
        wires[w] = p

    class Caught(Exception):
        pass

    def open_(label, p, checked):
        xb, mb, _ = p["B"]
        if checked and mb != (p["A"][2] ^ (dA if xb else 0)):
            raise Caught(f"Bob\u2019s share of {label} failed its MAC check (M \u2260 K \u2295 x\u00b7\u0394)")
        return p["A"][0] ^ xb

    reason = None
    out = None
    try:
        for w, op, ins, meta in ADDER:
            if op == "IN":
                owner, i = meta
                rA, rB = randbits(1), randbits(1)
                x = ((a if owner == "A" else b) >> i) & 1
                store(w, add_const(deal(rA, rB), x ^ rA ^ rB))
            elif op == "XOR":
                store(w, xor(wires[ins[0]], wires[ins[1]]))
            elif op == "AND":
                uA, uB, vA, vB, wA = (randbits(1) for _ in range(5))
                u, v = deal(uA, uB), deal(vA, vB)
                tw = deal(wA, ((uA ^ uB) & (vA ^ vB)) ^ wA)
                d = open_(f"{w} (d)", xor(wires[ins[0]], u), True)
                e = open_(f"{w} (e)", xor(wires[ins[1]], v), True)
                store(w, add_const(xor(xor(tw, scale(v, d)), scale(u, e)), d & e))
        bits = [open_(w, wires[w], check_output) for w in OUTPUTS]
        out = sum(bit << i for i, bit in enumerate(bits))
    except Caught as error:
        reason = str(error)
    done = all(w in wires for w in OUTPUTS)
    view = {
        "wires": {w: p["B"][0] for w, p in wires.items()},
        "aliceOutputShares": [wires[w]["A"][0] for w in OUTPUTS] if done else None,
        "sentOutputShares": [wires[w]["B"][0] for w in OUTPUTS] if reason is None else None,
        "aborted": reason is not None,
        "abortReason": reason,
    }
    return view, out


class GmwGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle
    with the method run and nothing else, as the page does.
    """

    def __init__(self, exercise="semi-honest", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        data = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self._exercise = exercise
        self._a, self._b = inputs_of(bytes(data))
        self._ran = None
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def run(self, deviation=None):
        """run(deviation) -> dict: the whole protocol once, with you deviating as described."""
        self._check_open()
        ex = EXERCISES[self._exercise]
        try:
            if self._ran is not None:
                raise GameError(ROUNDS_MESSAGE)
            flips, tag = parse_deviation(deviation)
        except GameError as error:
            return self._fail(error)
        if ex["macs"]:
            view, out = run_authenticated(self._a, self._b, set(flips), tag, ex["checkOutput"])
        else:
            view, out = run_semi_honest(self._a, self._b, set(flips))
        self._ran = (view["aborted"], out)
        view.update({"b": self._b, "exercise": self._exercise, "macs": ex["macs"], "outputChecked": ex["checkOutput"]})
        return view

    @property
    def runs(self):
        return 0 if self._ran is None else 1

    def finish(self, answer):
        """Score once: True when Alice accepted, the answer is her output, and no input explains it."""
        self._check_open()
        if self._ran is None:
            self._fail(GameError(FIRST_MESSAGE))
        ok = type(answer) is dict and set(answer) == {"s"} and type(answer["s"]) is int and 0 <= answer["s"] <= 31
        if not ok:
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        aborted, out = self._ran
        return (not aborted) and out is not None and answer["s"] == out and unexplained(self._a, out)
