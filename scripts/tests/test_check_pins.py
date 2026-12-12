"""Unit tests for scripts/check-pins.py (issue #4). Run: python3 -m unittest discover scripts/tests"""
import importlib.util
import os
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


if __name__ == "__main__":
    unittest.main()
