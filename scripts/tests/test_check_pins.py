"""Unit tests for scripts/check-pins.py (issue #4). Run: python3 -m unittest discover scripts/tests"""
import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "check_pins", os.path.join(os.path.dirname(__file__), "..", "check-pins.py")
)
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)

# The real pins, so a test changes one value and every other mapping is present.
FVA = cp.read_env(os.path.join(os.path.dirname(__file__), "..", "..", "toolchain", "versions.env"))
FVA.update({"KANI_RELEASE": "0.68.0", "FRAMA_C_VERSION": "33.0"})


def decl(**kw):
    d = {"key": "FRAMA_C_VERSION", "source": "toolkit", "ours": "33.0", "theirs": "25.0-beta",
         "reason": "r", "reviewed_by": None}
    d.update(kw)
    return d


class CheckPins(unittest.TestCase):
    def test_equal_pins_pass(self):
        rows, errors, _ = cp.check(FVA, {"open-pdd": {"KANI_RELEASE": "0.68.0"}}, [], False)
        self.assertEqual(errors, [])
        self.assertIn("equal", [r["status"] for r in rows])

    def test_undeclared_drift_fails(self):
        _, errors, _ = cp.check(FVA, {"open-pdd": {"KANI_RELEASE": "0.69.0"}}, [], False)
        self.assertTrue(any("undeclared drift" in e for e in errors))

    def test_missing_upstream_is_reported_not_equal(self):
        rows, errors, _ = cp.check(FVA, {"open-pdd": {}}, [], False)
        self.assertEqual(errors, [])
        self.assertTrue(rows)
        self.assertTrue(all(r["status"] == "not-pinned-upstream" for r in rows))

    def test_declared_open_divergence_warns_and_strict_fails(self):
        src = {"toolkit": {"frama_c": "25.0-beta (Manganese)"}}
        _, errors, warnings = cp.check(FVA, src, [decl()], False)
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)
        _, errors, _ = cp.check(FVA, src, [decl()], True)
        self.assertEqual(len(errors), 1)

    def test_reviewed_divergence_passes_strict(self):
        src = {"toolkit": {"frama_c": "25.0-beta"}}
        _, errors, warnings = cp.check(FVA, src, [decl(reviewed_by="assurance lead")], True)
        self.assertEqual((errors, warnings), ([], []))

    def test_moved_pin_makes_declaration_stale(self):
        src = {"toolkit": {"frama_c": "26.0"}}
        _, errors, _ = cp.check(FVA, src, [decl()], False)
        self.assertTrue(any("review the divergence again" in e for e in errors))

    def test_declaration_no_longer_observed_fails(self):
        src = {"toolkit": {"frama_c": "33.0"}}
        _, errors, _ = cp.check(FVA, src, [decl()], False)
        self.assertTrue(any("no longer observed" in e for e in errors))

    def test_malformed_declaration_fails(self):
        _, errors, _ = cp.check(FVA, {}, [{"key": "X"}], False)
        self.assertTrue(any("lacks" in e for e in errors))

    def test_duplicate_declaration_identity_rejected(self):
        # A stale record followed by a matching reviewed one must not pass,
        # even under --strict: the first record was silently discarded.
        src = {"toolkit": {"frama_c": "25.0-beta"}}
        stale = decl(ours="32.0")
        reviewed = decl(reviewed_by="assurance lead")
        _, errors, _ = cp.check(FVA, src, [stale, reviewed], True)
        self.assertTrue(any("duplicate" in e.lower() for e in errors), errors)
        # Reverse order is a duplicate too, not a silent replacement.
        _, errors, _ = cp.check(FVA, src, [reviewed, stale], True)
        self.assertTrue(any("duplicate" in e.lower() for e in errors), errors)

    def test_reviewer_must_be_nonempty_string(self):
        src = {"toolkit": {"frama_c": "25.0-beta"}}
        for bad in (True, "   ", "", 42, None):
            with self.subTest(reviewed_by=bad):
                rows, errors, _ = cp.check(FVA, src, [decl(reviewed_by=bad)], True)
                self.assertEqual(len(errors), 1, rows)
                self.assertIn("declared-open", [r["status"] for r in rows])

    def _write(self, root, rel, text):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return p

    def _main(self, argv):
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            return cp.main(argv)

    def test_main_input_errors_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            fva = self._write(td, "versions.env", "KANI_RELEASE=0.68.0\n")
            open_pdd = os.path.join(td, "open-pdd")
            self._write(open_pdd, "toolchain/x.env", "KANI_RELEASE=0.68.0\n")
            empty = os.path.join(td, "empty")
            os.makedirs(empty)
            bad_toolkit = os.path.join(td, "toolkit-bad")
            self._write(bad_toolkit, "docs/tool-versions.json", "{not json")
            bad_div = self._write(td, "bad-divergences.json", "{not json")
            cases = [
                # empty --open-pdd dir (no toolchain/*.env)
                ["--open-pdd", empty, "--fva", fva],
                # missing --open-pdd dir
                ["--open-pdd", os.path.join(td, "nope"), "--fva", fva],
                # missing FVA pins file
                ["--open-pdd", open_pdd, "--fva", os.path.join(td, "gone.env")],
                # missing toolkit checkout file
                ["--open-pdd", open_pdd, "--fva", fva, "--toolkit", empty],
                # malformed toolkit JSON
                ["--open-pdd", open_pdd, "--fva", fva, "--toolkit", bad_toolkit],
                # malformed divergences JSON
                ["--open-pdd", open_pdd, "--fva", fva, "--divergences", bad_div],
            ]
            for argv in cases:
                with self.subTest(argv=argv):
                    self.assertEqual(self._main(argv), 2)

    def test_reason_must_be_nonempty_string(self):
        # reason: true / whitespace-only must not become declared-reviewed,
        # even with a valid reviewer under --strict.
        src = {"toolkit": {"frama_c": "25.0-beta"}}
        for bad in (True, "   ", "", 42, None):
            with self.subTest(reason=bad):
                rows, errors, _ = cp.check(
                    FVA, src, [decl(reason=bad, reviewed_by="assurance lead")], True)
                self.assertNotIn("declared-reviewed", [r["status"] for r in rows])
                self.assertTrue(any("lacks" in e and "reason" in e for e in errors), errors)
        missing = decl(reviewed_by="assurance lead")
        del missing["reason"]
        rows, errors, _ = cp.check(FVA, src, [missing], True)
        self.assertNotIn("declared-reviewed", [r["status"] for r in rows])
        self.assertTrue(any("lacks" in e and "reason" in e for e in errors), errors)

    def test_main_nonstring_identity_fields_exit_2(self):
        # Non-string key/source must route through the input-error handler
        # (exit 2), not crash or silently pass.
        with tempfile.TemporaryDirectory() as td:
            fva = self._write(td, "versions.env", "KANI_RELEASE=0.68.0\n")
            open_pdd = os.path.join(td, "open-pdd")
            self._write(open_pdd, "toolchain/x.env", "KANI_RELEASE=0.68.0\n")
            base = {"key": "FRAMA_C_VERSION", "source": "toolkit", "ours": "33.0",
                    "theirs": "25.0-beta", "reason": "r", "reviewed_by": "lead"}
            variants = []
            for field in ("key", "source"):
                for bad in (["FRAMA_C_VERSION"], True, 42):
                    d = dict(base)
                    d[field] = bad
                    variants.append(d)
            for d in variants:
                with self.subTest(decl=d):
                    div = self._write(td, "divergences.json",
                                      json.dumps({"divergences": [d]}))
                    self.assertEqual(
                        self._main(["--open-pdd", open_pdd, "--fva", fva,
                                    "--divergences", div]), 2)

    def test_main_drift_still_exits_1(self):
        with tempfile.TemporaryDirectory() as td:
            fva = self._write(td, "versions.env", "KANI_RELEASE=0.68.0\n")
            open_pdd = os.path.join(td, "open-pdd")
            self._write(open_pdd, "toolchain/x.env", "KANI_RELEASE=0.69.0\n")
            self.assertEqual(self._main(["--open-pdd", open_pdd, "--fva", fva]), 1)


if __name__ == "__main__":
    unittest.main()
