#!/usr/bin/env python3
"""Pin drift check: one toolchain of record (issue #4).

Compares FVA's toolchain/versions.env with the pins the other two repos
declare:

- open-pdd (the trusted core): toolchain/*.env at OPEN_PDD_REV;
- safety-analysis-toolkit: docs/tool-versions.json at SAT_REV.

Every mapped pin must be equal, or be declared in
toolchain/pin-divergences.json with a reason. The check fails when:

- a mapped pin differs and no declaration covers it (undeclared drift);
- a declaration no longer matches what is observed (the pins moved, so
  the divergence needs a fresh review), or is malformed.

Declarations without a named reviewer are reported as OPEN. With
--strict, open declarations fail too.

A pin missing on the other side is reported, never treated as equal.

Usage:
  scripts/check-pins.py --open-pdd <open-pdd checkout> [--toolkit <toolkit checkout>]
                        [--fva toolchain/versions.env]
                        [--divergences toolchain/pin-divergences.json]
                        [--strict] [--json]
Exit 0 = no undeclared drift, 1 = drift, 2 = usage or input error.
"""
import argparse
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# (FVA key, source, source key, normaliser for both sides)
#
# Normalisers make like-for-like comparisons: the Verus Rust toolchain is
# pinned with its target triple here and bare in the toolkit, and the
# toolkit writes Frama-C with its codename.


def ident(v):
    return v.strip()


def rust_version(v):
    m = re.match(r"\s*(\d+\.\d+\.\d+)", v)
    return m.group(1) if m else v.strip()


def first_token(v):
    return v.strip().split()[0] if v.strip() else ""


def ocaml_compiler(v):
    return re.sub(r"^ocaml-base-compiler\.", "", v.strip())


MAPPINGS = [
    # open-pdd (trusted core)
    ("VERUS_RELEASE", "open-pdd", "VERUS_RELEASE", ident),
    ("VERUS_SHA256_X86_LINUX", "open-pdd", "VERUS_SHA256_X86_LINUX", ident),
    ("VERUS_RUST_TOOLCHAIN", "open-pdd", "VERUS_RUST_TOOLCHAIN", ident),
    ("KANI_RELEASE", "open-pdd", "KANI_RELEASE", ident),
    ("KANI_NIGHTLY", "open-pdd", "KANI_NIGHTLY", ident),
    ("KANI_SHA256_X86_LINUX", "open-pdd", "KANI_BUNDLE_SHA256", ident),
    ("FRAMA_C_VERSION", "open-pdd", "FRAMA_C_VERSION", ident),
    ("FRAMA_C_OCAML_SWITCH", "open-pdd", "OCAML_VERSION", ident),
    ("CBMC_VERSION", "open-pdd", "CBMC_VERSION", ident),
    ("ALTERGO_VERSION", "open-pdd", "ALT_ERGO_VERSION", ident),
    # safety-analysis-toolkit
    ("RUST_WORKSPACE_VERSION", "toolkit", "rust", rust_version),
    ("VERUS_RUST_TOOLCHAIN", "toolkit", "rust", rust_version),
    ("FRAMA_C_VERSION", "toolkit", "frama_c", first_token),
    ("FRAMA_C_OCAML_SWITCH", "toolkit", "frama_c_opam_compiler", ocaml_compiler),
    ("ESBMC_VERSION", "toolkit", "esbmc", ident),
    ("LLVM_VERSION", "toolkit", "llvm", ident),
]


def read_env(path):
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line.rstrip("\n"))
            if m:
                out[m.group(1)] = m.group(2)
    return out


def read_open_pdd(checkout):
    pins = {}
    files = sorted(glob.glob(os.path.join(checkout, "toolchain", "*.env")))
    if not files:
        raise SystemExit(f"check-pins: no toolchain/*.env under {checkout}")
    for p in files:
        pins.update(read_env(p))
    return pins, [os.path.relpath(p, checkout) for p in files]


def read_toolkit(checkout):
    p = os.path.join(checkout, "docs", "tool-versions.json")
    with open(p, encoding="utf-8") as f:
        data = json.load(f)
    return {k: v for k, v in data.items() if isinstance(v, str)}, ["docs/tool-versions.json"]


def check(fva, sources, declarations, strict):
    """Pure core of the check; returns (rows, errors, warnings)."""
    rows, errors, warnings = [], [], []
    declared = {}
    for d in declarations:
        if not isinstance(d, dict):
            errors.append(f"declaration {d!r} is not an object")
            continue
        missing = [k for k in ("key", "source", "ours", "theirs") if not d.get(k)]
        if not (isinstance(d.get("reason"), str) and d["reason"].strip()):
            missing.append("reason")
        if missing:
            errors.append(f"declaration {d!r} lacks {', '.join(missing)}")
            continue
        if not isinstance(d["key"], str) or not isinstance(d["source"], str):
            # Route through main()'s input-error handler (exit 2) instead of
            # crashing on an unhashable identity or silently ignoring it.
            raise TypeError(f"declaration key/source must be strings: {d!r}")
        identity = (d["key"], d["source"])
        if identity in declared:
            errors.append(
                f"duplicate declaration for {d['key']} from {d['source']} "
                "(one declaration per key/source)"
            )
            continue
        declared[identity] = d
    used = set()
    for key, source, their_key, norm in MAPPINGS:
        if source not in sources:
            continue
        theirs_raw = sources[source].get(their_key)
        ours_raw = fva.get(key)
        row = {"key": key, "source": source, "their_key": their_key}
        if ours_raw is None:
            row.update(status="missing-here")
            errors.append(f"{key}: not pinned in FVA but mapped to {source}:{their_key}")
        elif theirs_raw is None:
            row.update(status="not-pinned-upstream", ours=norm(ours_raw))
        else:
            ours, theirs = norm(ours_raw), norm(theirs_raw)
            row.update(ours=ours, theirs=theirs)
            if ours == theirs:
                row["status"] = "equal"
            else:
                d = declared.get((key, source))
                if d is None:
                    row["status"] = "drift"
                    errors.append(
                        f"{key}: FVA pins {ours}, {source} ({their_key}) pins {theirs} "
                        "(undeclared drift: align the pins or declare it in toolchain/pin-divergences.json)"
                    )
                else:
                    used.add((key, source))
                    if d["ours"] != ours or d["theirs"] != theirs:
                        row["status"] = "declaration-stale"
                        errors.append(
                            f"{key}: declared divergence was {d['ours']} vs {d['theirs']}, now {ours} vs {theirs} "
                            "(pins moved: review the divergence again)"
                        )
                    elif not (isinstance(d.get("reviewed_by"), str) and d["reviewed_by"].strip()):
                        row["status"] = "declared-open"
                        msg = f"{key}: {ours} vs {source} {theirs}, declared but not yet reviewed ({d['reason']})"
                        (errors if strict else warnings).append(msg)
                    else:
                        row["status"] = "declared-reviewed"
        rows.append(row)
    for (key, source), d in declared.items():
        if (key, source) not in used and source in sources:
            errors.append(
                f"{key}: declared divergence from {source} no longer observed (remove the declaration)"
            )
    return rows, errors, warnings


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--fva", default=os.path.join(ROOT, "toolchain", "versions.env"))
    ap.add_argument("--open-pdd", required=True, help="open-pdd checkout at OPEN_PDD_REV")
    ap.add_argument("--toolkit", help="safety-analysis-toolkit checkout at SAT_REV")
    ap.add_argument("--divergences", default=os.path.join(ROOT, "toolchain", "pin-divergences.json"))
    ap.add_argument("--strict", action="store_true", help="unreviewed declarations fail too")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    try:
        fva = read_env(a.fva)
        sources, read = {}, []
        sources["open-pdd"], files = read_open_pdd(a.open_pdd)
        read += [f"open-pdd:{f}" for f in files]
        if a.toolkit:
            sources["toolkit"], files = read_toolkit(a.toolkit)
            read += [f"toolkit:{f}" for f in files]
        declarations = []
        if os.path.exists(a.divergences):
            with open(a.divergences, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict) or not isinstance(data.get("divergences", []), list):
                raise ValueError(
                    f"{a.divergences}: expected an object with a 'divergences' list"
                )
            declarations = data.get("divergences", [])
        # Inside the handler on purpose: invalid declaration field types
        # raise here and are classified as input errors (exit 2), while
        # comparison failures are returned as errors (exit 1).
        rows, errors, warnings = check(fva, sources, declarations, a.strict)
    except SystemExit as e:
        # read_open_pdd raises SystemExit(message) for an empty/missing
        # checkout; documented input errors are exit 2, not drift (1).
        print(e.code if isinstance(e.code, str) else f"check-pins: input error: {e}", file=sys.stderr)
        return 2
    except (OSError, ValueError, AttributeError, TypeError, KeyError) as e:
        print(f"check-pins: input error: {e}", file=sys.stderr)
        return 2

    if a.json:
        print(json.dumps({"read": read, "rows": rows, "errors": errors, "warnings": warnings}, indent=2))
    else:
        print("pin check read: " + ", ".join(read))
        for r in rows:
            detail = f"{r.get('ours', '-')} vs {r.get('theirs', '-')}"
            print(f"  {r['status']:<19} {r['key']:<24} {r['source']}:{r['their_key']:<24} {detail}")
        for w in warnings:
            print(f"OPEN  {w}")
        for e in errors:
            print(f"DRIFT {e}")
        print("pin check: " + ("FAILED" if errors else "ok") + f" ({len(errors)} error(s), {len(warnings)} open)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
