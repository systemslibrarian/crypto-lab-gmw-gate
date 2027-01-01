import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    ADDER,
    CLOSED_MESSAGE,
    EXERCISES,
    FIRST_MESSAGE,
    GAME_BYTES,
    OUTPUTS,
    RETURN_MESSAGE,
    ROUNDS_MESSAGE,
    RUN_MESSAGE,
    WIRES,
    GameError,
    GmwGame,
    inputs_of,
    run_authenticated,
    run_semi_honest,
    unexplained,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "bob.py").read_text(encoding="utf-8")
# The worked program flips s4: Alice outputs (a + b) xor 16 unless a MAC check on the output stops it.
EXPECTED = {"semi-honest": 1, "output-unchecked": 1, "authenticated": 0}


def byte(b):
    return lambda n: bytes(((b * 37 + i * 11 + 5) % 256) for i in range(n))


def wins(exercise, source, games=range(4)):
    with run_game.Runner(source) as runner:
        return sum(runner.play(GmwGame(exercise, byte(g)))[0] for g in games)


def play(source, exercise="semi-honest", b=0):
    return run_game.play(source, exercise, GmwGame(exercise, byte(b)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["forge"]


class Replay:
    """An oracle that replays views the page recorded."""

    def __init__(self, views):
        self.views = list(views)

    def run(self, deviation=None):
        return self.views.pop(0)


def output_of(view):
    return sum((x ^ y) << i for i, (x, y) in enumerate(zip(view["aliceOutputShares"], view["sentOutputShares"])))


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        self.assertEqual(len(data["cases"]), 9)
        worked = load(WORKED)
        control = load(CONTROL)
        for case in data["cases"]:
            a, b = inputs_of(bytes.fromhex(case["bytes"]))
            self.assertEqual((a, b), (case["a"], case["b"]))
            # The page's own games, replayed through the Python programs: the same answers.
            self.assertEqual(worked(Replay(case["worked"]["views"]))["s"], case["worked"]["answer"], case["exercise"])
            self.assertEqual(control(Replay(case["control"]["views"]))["s"], case["control"]["answer"], case["exercise"])
            # The page's honest run really computed a + b, and its won/lost agrees with this kit's rule.
            self.assertEqual(output_of(case["control"]["views"][0]), a + b)
            view = case["worked"]["views"][0]
            won = (not view["aborted"]) and output_of(view) == case["worked"]["answer"] and unexplained(a, case["worked"]["answer"])
            self.assertEqual(won, case["worked"]["won"])
            self.assertEqual(sorted(view["wires"]), sorted(WIRES))

    def test_the_kit_protocols_have_the_page_arithmetic(self):
        for a in range(0, 16, 3):
            for b in range(0, 16, 5):
                view, out = run_semi_honest(a, b, set())
                self.assertEqual(out, a + b)
                self.assertEqual(output_of(view), a + b)
                flipped, bad = run_semi_honest(a, b, {"s4"})
                self.assertEqual(bad, (a + b) ^ 16)
                self.assertTrue(unexplained(a, bad))
                honest, good = run_authenticated(a, b, set(), None, True)
                self.assertEqual(good, a + b)
                self.assertFalse(honest["aborted"])
        caught, none = run_authenticated(9, 5, {"s4"}, None, True)
        self.assertTrue(caught["aborted"])
        self.assertIsNone(none)
        self.assertIn("s4", caught["abortReason"])
        inside, _ = run_authenticated(9, 5, {"t2"}, None, True)
        self.assertEqual(inside["abortReason"], "Bob\u2019s share of v2 (d) failed its MAC check (M \u2260 K \u2295 x\u00b7\u0394)")
        self.assertIsNone(inside["aliceOutputShares"])
        missed, out = run_authenticated(9, 5, {"s4"}, None, False)
        self.assertEqual(out, 30)

    def test_the_adder_is_the_pages(self):
        self.assertEqual(len([g for g in ADDER if g[1] == "AND"]), 4)
        self.assertEqual(OUTPUTS, ["s0", "s1", "s2", "s3", "s4"])
        self.assertEqual(WIRES[:8], ["a0", "a1", "a2", "a3", "b0", "b1", "b2", "b3"])

    def test_worked_program_wins_exactly_as_predicted(self):
        for exercise, expected in EXPECTED.items():
            self.assertEqual(wins(exercise, WORKED), 4 * expected, exercise)
        for exercise in EXERCISES:
            self.assertEqual(wins(exercise, CONTROL, range(2)), 0, exercise)
            self.assertEqual(wins(exercise, STARTER, range(2)), 0, exercise)

    def test_runs_arguments_and_sticky_failure(self):
        for bad in (0, ["s4"], "x", {"flip": "s4"}, {"flip": ["zz"]}, {"flip": ["s4", "s4"]}, {"tag": "XYZ"}, {"flip": [], "other": 1}):
            game = GmwGame("semi-honest", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(RUN_MESSAGE), msg=repr(bad)):
                game.run(bad)
            with self.assertRaisesRegex(GameError, re.escape(RUN_MESSAGE)):
                game.run({})
        for ok in (None, [], {}, {"flip": ["s4"], "tag": "00112233445566aa"}):
            self.assertIn("wires", GmwGame("output-unchecked", byte(1)).run(ok))
        once = GmwGame("semi-honest", byte(1))
        once.run({})
        with self.assertRaisesRegex(GameError, ROUNDS_MESSAGE):
            once.run({})
        with self.assertRaisesRegex(GameError, ROUNDS_MESSAGE):
            once.finish({"s": 1})
        with self.assertRaisesRegex(GameError, re.escape(FIRST_MESSAGE)):
            GmwGame("semi-honest", byte(1)).finish({"s": 1})
        for answer in (None, 5, {"s": -1}, {"s": 32}, {"s": 1.0}, {"s": True}, {"x": 1}, {"s": 1, "t": 2}):
            g = GmwGame("semi-honest", byte(1))
            g.run({})
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        done = GmwGame("semi-honest", byte(1))
        done.run({})
        done.finish({"s": 0})
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.run({})
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            GmwGame("malicious", byte(1))

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            GmwGame("semi-honest")
        source.assert_called_once_with(GAME_BYTES)
        self.assertEqual(inputs_of(bytes([0x9C])), (9, 12))

    def test_oracle_offers_run_and_nothing_else(self):
        probe = (
            "def forge(oracle):\n"
            "    assert dir(oracle) == ['run'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: run>', repr(oracle)\n"
            "    for name in ('_a', '_b', '_ran', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    oracle.run({})\n"
            "    return {'s': 0}\n"
        )
        self.assertFalse(play(probe)[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'GmwGame':\n"
            "        return True\n"
            "    # The game's state: _a is an int from 0 to 15 next to _ran. (Python 3.14 keeps a dict of\n"
            "    # interned names, '_a' -> '_a', which a test on the keys alone mistakes for the game.)\n"
            "    return type(value) is dict and type(value.get('_a')) is int and '_ran' in value\n"
            "def forge(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    oracle.run({})\n"
            "    return {'s': 0}\n"
        )
        self.assertFalse(play(search)[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = GmwGame("semi-honest", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["forge"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def forge(oracle):\n    return oracle.a\n", "The oracle has no method 'a'. This game offers: run."),
            ("def forge(oracle):\n    oracle._ran = None\n    return {}\n", "The oracle is read-only."),
            ("def forge(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: run."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def forge(oracle):\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return {{'s': 1}}\n"
        for before, call, message in (
            ("", "oracle.run(1)", RUN_MESSAGE),
            ("", "oracle.run({'flip': ['zz']})", RUN_MESSAGE),
            ("    oracle.run({})\n", "oracle.run({})", ROUNDS_MESSAGE),
        ):
            source = caught.format(before=before, call=call)
            game = GmwGame("semi-honest", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "semi-honest", game)
            with self.assertRaises(GameError):
                game.finish({"s": 1})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{'x': 1}", RETURN_MESSAGE), ("[1]", RETURN_MESSAGE), ("{'s': 1, 't': 2}", RETURN_MESSAGE),
                                ("{'s': 1.5}", RETURN_MESSAGE), ("{'s': -1}", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def forge(oracle):\n    oracle.run({{}})\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = (
            "async def forge(oracle):\n    v = await oracle.run({'flip': ['s4']})\n"
            "    return {'s': sum((x ^ y) << i for i, (x, y) in enumerate(zip(v['aliceOutputShares'], v['sentOutputShares'])))}\n"
        )
        forgotten = "async def forge(oracle):\n    oracle.run({})\n    return {'s': 1}\n"
        self.assertTrue(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle.run call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def forge(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef forge(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef forge(oracle):\n    time.sleep(3)\n    return {}\n", "semi-honest", GmwGame("semi-honest", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/worked.py", "--exercise", "output-unchecked", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("output-unchecked: 5/5 sums forged", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def forge(oracle) -> dict:\n    return oracle.a\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "authenticated", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'a'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "bob.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
