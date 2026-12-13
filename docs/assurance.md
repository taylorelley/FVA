# Assurance views and supply-chain evidence

Issues #8 and #9. Both are views over an evidence bundle (`fva-mcp
export`). Neither is a compliance claim.

## Standards as data

`profiles/*.json` describe a standard as objective identifiers, our own
one-line summaries and the evidence each objective needs. No standard
text is reproduced. Every summary is marked **[verify]**: it is our
reading until checked against the purchased or published text.

| Profile | Standard |
| --- | --- |
| `generic` | FVA's own gate set |
| `ed-153` | EUROCAE ED-153. The `ED153-*` identifiers are FVA's own grouping: map each to the objective number in the purchased text. |
| `nist-ssdf` | NIST SP 800-218 v1.1 practices |
| `iec-62443-4-1` | IEC 62443-4-1 practices |

Evidence selectors: `gate:<name>`, `requirements:labelled`,
`register:signed-off`, `replay:bundle`, `toolchain:pinned`, `sbom`,
`provenance`, `provenance:signed`, `diff:clean`, `dependency-review`,
`agent:approval-log`, `agent:model-identity`, `agent:guard-log`.

Profiles for DO-178C, IEC 61508, EN 50716, ISO 26262, ISO/SAE 21434 and
ED-205A are not written yet. The profile chooser in open-pdd
(open-pdd#25) is a separate repository; when it lands, these files are
the data it would point at.

## Compliance matrix

```
fva assurance matrix --bundle <bundle> --profile generic --profile nist-ssdf [--out <dir>]
```

Each objective is `met` (every selector satisfied), `open`, or `n/a`
with a reason declared in `assurance/na.json` (`{"generic:GEN-9":
"greenfield: no legacy system"}`). An objective is never n/a without a
reason. Each row links the bundle files that support it, with their
SHA-256. Output: Markdown, CSV and JSON.

## Assurance case (GSN)

```
fva assurance gsn --bundle <bundle> [--out <dir>]
fva assurance approve <claim-id> --bundle <bundle> --by "<name>" [--approval APR-n]
```

- A top claim, a strategy per evidence label (proved, tested, assumed), a
  claim per requirement, and solutions linked to evidence files by hash.
- With a differential run in the bundle, the port pattern is added:
  "the new code is equivalent to the legacy system", decomposed into
  differential evidence, platform-hazard analysis
  (safety-analysis-toolkit#12; undeveloped until that evidence exists)
  and proofs, with the diff normalisers as an explicit assumption.
- Every claim is a draft (`undeveloped`) until a named person approves it.
  Approval is a human gate: the first `approve` raises a ledger request
  (default no); after `fva approve APR-n --yes`, re-run with
  `--approval APR-n`. The approval records the hash of each evidence file
  the claim rests on; when any of them changes, the claim shows `stale`.
- Output: `gsn.json` (FVA's own GSN JSON form) and `gsn.svg`. OMG SACM
  export is not implemented.

The workbench's Assurance view lists the claims (stale first), shows the
diagram and the matrices, and the dependency-review findings.

## Supply-chain evidence in the bundle

`fva-mcp export` adds:

- `sbom.cdx.json`: CycloneDX 1.5 from Cargo.lock and package-lock.json.
  C/C++ components must be declared in `sbom-extra.json`; without it the
  SBOM states that it does not cover the C/C++ build.
- `provenance.intoto.json`: SLSA provenance v1 in an in-toto Statement:
  source commit and dirty flag, toolchain revision, open-pdd revision,
  every bundle file as a subject. Unsigned, so SLSA Build L1 at most;
  `provenance:signed` objectives stay open.
- The SHA-256 of every file in the manifest.

`fva-mcp replay` checks all of it before re-running any gate: sealed
hashes, provenance subjects, and the SBOM regenerated from the bundled
project.

## Dependency review

```
fva supply-chain [--project <rust project>]
```

Runs cargo-audit, cargo-deny (policy in `deny.toml`) and cargo-vet.
Results become findings in `.fva/supply-chain.json`. A tool that is not
installed is recorded as not run, never as clean. A finding clears only
through an exception in `supply-chain-exceptions.json` with a named
reviewer; reviewed exceptions appear in the assumption register.
cargo-deny warnings (duplicate versions) are listed but do not block.
cargo-vet's report is not parsed: a failing run becomes one finding with
the tool's own text.

State of the FVA workspace itself on 2026-12-13: cargo-audit flags
RUSTSEC-2026-0543 (`chrono` unmaintained, reached through `rmcp`);
cargo-deny flags `version-ranges` (MPL-2.0, build-time only through
typify), recorded as an exception awaiting review; cargo-vet is not
installed. `deny.toml`'s licence allow-list is a proposal for the
licence owner.

## Agent-specific controls

- Approval log: every approval request and decision in the ledger
  (`agent:approval-log` is open while any request is undecided).
- Model and endpoint identity per change: repair proposals record the
  model and endpoint, and every applied change is logged with its
  approval id (`changes` in the ledger).
- Guard-hook refusal log: FVA does not ship a guard hook yet, so
  `agent:guard-log` stays open until `.fva/guard-log.jsonl` is produced
  by one.
