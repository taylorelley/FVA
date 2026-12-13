//! Shared result schema types.
//!
//! The single source of truth is `schema/result.schema.json` at the repo
//! root. The Rust types are generated from it at build time by typify's
//! import macro, so they cannot drift from the schema (ADR-0003): a
//! schema change forces a regeneration at compile time, and the golden
//! tests below fail if the schema and the types stop agreeing.
//!
//! The hand-written part of this crate is [`validate`], which checks any
//! JSON value against the schema itself — used by adapter tests and by
//! the tool layer before a result is recorded.

// Generated from schema/result.schema.json (path relative to this crate's
// manifest directory; regenerates at build time, so it cannot drift).
typify::import_types!(
    schema = "../../schema/result.schema.json",
    derives = [::serde::Serialize, ::serde::Deserialize],
    patch = {
        FvaProverResultProver = { rename = "Prover" },
        FvaProverResultCoverage = { rename = "Coverage" },
        FvaProverResultCounterexample = { rename = "Counterexample" },
        FvaProverResultVerdict = { rename = "Verdict" },
        FvaProverResultGatesItem = { rename = "GateResult" },
        FvaProverResultGatesItemStatus = { rename = "GateStatus" },
        FvaProverResultDifferential = { rename = "Differential" },
        FvaProverResultDifferentialOutcome = { rename = "DiffOutcome" },
        FvaProverResultDifferentialEvidenceLabel = { rename = "EvidenceLabel" },
    },
);

/// The schema document this crate's types were generated from.
pub const SCHEMA: &str = include_str!("../../../schema/result.schema.json");

/// Validate a JSON value (as a `serde_json::Value`) against the result
/// schema. Returns the list of validation errors (empty = valid).
pub fn validate(value: &serde_json::Value) -> Result<(), Vec<String>> {
    let schema: serde_json::Value =
        serde_json::from_str(SCHEMA).expect("result.schema.json must be valid JSON");
    let mut errors: Vec<String> = match jsonschema::validate(&schema, value) {
        Ok(()) => Vec::new(),
        Err(e) => vec![e.to_string()],
    };
    // The conditional rule (a failed verdict must carry its
    // counterexample) is not expressible in a form typify supports, so it
    // is enforced here and covered by the tests below.
    if value.get("verdict").and_then(|v| v.as_str()) == Some("failed")
        && value.get("counterexample").is_none()
    {
        errors.push("verdict 'failed' requires a counterexample".to_string());
    }
    // The (verdict, differential.outcome) pairing is likewise a cross-field
    // rule typify cannot express; enforce it here (like the counterexample
    // rule above) rather than in the JSON schema, whose generated types
    // would drift. Results without a differential object are unaffected.
    if let Some(outcome) = value
        .get("differential")
        .and_then(|d| d.get("outcome"))
        .and_then(|o| o.as_str())
    {
        let verdict = value.get("verdict").and_then(|v| v.as_str()).unwrap_or("?");
        let want = match outcome {
            "equal" => Some("proved"),
            "diverged" => Some("failed"),
            "oracle-failed" => Some("unknown"),
            _ => None,
        };
        if let Some(want) = want {
            if verdict != want {
                errors.push(format!(
                    "differential outcome '{outcome}' requires verdict '{want}', got '{verdict}'"
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base(verdict: &str) -> serde_json::Value {
        json!({
            "verdict": verdict,
            "prover": {"name": "kani", "version": "0.68.0"},
            "assumptions": [],
            "coverage": {"summary": "4 harnesses, bounded"},
            "log_path": "pdd/results/verify.txt"
        })
    }

    #[test]
    fn proved_result_validates() {
        assert!(validate(&base("proved")).is_ok());
    }

    #[test]
    fn failed_requires_counterexample() {
        let mut v = base("failed");
        assert!(
            validate(&v).is_err(),
            "failed without counterexample must be rejected"
        );
        v["counterexample"] = json!({"input": "count = 9 after write to a full buffer"});
        assert!(validate(&v).is_ok());
    }

    #[test]
    fn unknown_and_timeout_validate() {
        assert!(validate(&base("unknown")).is_ok());
        assert!(validate(&base("timeout")).is_ok());
    }

    fn with_differential(verdict: &str, outcome: &str) -> serde_json::Value {
        let mut v = base(verdict);
        if verdict == "failed" {
            v["counterexample"] = json!({"input": "differs"});
        }
        v["differential"] = json!({
            "case_id": "C1",
            "outcome": outcome,
            "evidence_label": "tested",
            "oracle": "legacy",
            "candidate": "port",
            "normalisers_sha256": "abc",
            "replay": "fva-mcp diff --config diff --case C1"
        });
        v
    }

    #[test]
    fn differential_outcome_must_pair_with_verdict() {
        // The three valid pairs.
        assert!(validate(&with_differential("proved", "equal")).is_ok());
        assert!(validate(&with_differential("failed", "diverged")).is_ok());
        assert!(validate(&with_differential("unknown", "oracle-failed")).is_ok());
        // Mismatched pairs are rejected (the CodeRabbit finding).
        assert!(validate(&with_differential("proved", "oracle-failed")).is_err());
        assert!(validate(&with_differential("proved", "diverged")).is_err());
        assert!(validate(&with_differential("failed", "equal")).is_err());
        assert!(validate(&with_differential("unknown", "equal")).is_err());
        assert!(validate(&with_differential("timeout", "equal")).is_err());
        // No differential object: still valid (existing behaviour).
        assert!(validate(&base("proved")).is_ok());
    }

    #[test]
    fn verdict_without_prover_is_rejected() {
        let mut v = base("proved");
        v.as_object_mut().unwrap().remove("prover");
        assert!(validate(&v).is_err());
    }

    #[test]
    fn unknown_verdict_is_rejected() {
        assert!(validate(&base("maybe")).is_err());
    }

    #[test]
    fn generated_types_round_trip() {
        // The generated type and the schema must agree: a proved result
        // serialises to JSON that validates.
        let r = FvaProverResult {
            verdict: Verdict::Proved,
            prover: Prover {
                name: "verus".to_string(),
                version: "0.2026.11.02".to_string(),
            },
            assumptions: vec![],
            coverage: Coverage {
                summary: "22 verified, 0 errors".to_string(),
            },
            log_path: "pdd/results/verify.txt".to_string(),
            counterexample: None,
            gates: vec![],
            differential: None,
        };
        let v = serde_json::to_value(&r).unwrap();
        assert!(validate(&v).is_ok(), "{v}");
        let back: FvaProverResult = serde_json::from_value(v).unwrap();
        assert_eq!(back.verdict, Verdict::Proved);
    }
}
