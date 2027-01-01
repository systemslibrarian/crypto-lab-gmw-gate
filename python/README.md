# GMW Gate — Python kit

Play a malicious Bob against Alice and make her accept a sum that no input of yours explains, in plain Python.

```bash
python run_game.py starters/bob.py --exercise semi-honest
python run_game.py solutions/worked.py --exercise authenticated --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def forge(oracle) -> dict:`. It calls
`oracle.run({"flip": [wire ids], "tag": "16 hex digits"})` once — both keys
optional — and returns `{"s": int}`, the sum Alice output. You win when she did
not abort, `s` is her output, and no b from 0 to 15 gives a + b = s.

As on the page, your program runs in a separate Python process. It receives an
oracle with the method `run` and nothing else. A second run, a bad dict, a
malformed answer, an exception or more than 4 seconds ends the whole run.

## Exercises

- `semi-honest`: GMW; Alice checks only that what you send is well formed.
- `output-unchecked`: a MAC on every share, checked at every AND opening but not at the output.
- `authenticated`: MACs checked at every opening, the output included.

## Files

- `labkit/game.py` — the game. The page runs the real protocols (every AND gate
  a Chou–Orlandi OT on ristretto255; the MAC comparison with a trusted dealer);
  this kit runs the same share arithmetic with an ideal OT and the same 64-bit MACs.
- `fixtures/cases.json` — nine games the page ran, with the views each program
  saw; the tests replay them through the programs here.
- `starters/bob.py` — follow the protocol and report the sum (never a win).
- `solutions/worked.py` — flip your share of s4: success 1, 1, 0.
- `solutions/control.py` — follow the protocol: never a win.
