//! `fva diff`: the differential oracle runner (issue #2).
//!
//! Runs every corpus case against an oracle (the legacy behaviour: the
//! AIX binary under aixemu, a VM, real hardware over SSH, or a local
//! build) and a candidate (the new code), normalises each output channel
//! with the declared, locked normalisers, and records one schema result
//! per case:
//!
//! - `equal`: normalised outputs match. Verdict `proved` for the narrow
//!   obligation "equal on this case"; the requirement's evidence label is
//!   `tested`, never `proved`.
//! - `diverged`: verdict `failed`, the counterexample carries the minimal
//!   diff and the replay command.
//! - `oracle-failed`: the oracle could not produce a reference (did not
//!   start, timed out, killed by a signal). Verdict `unknown`.
//!
//! Normalisers are assumptions: each one applied is listed in the
//! result's assumptions, and the whole file is locked by hash. A run
//! refuses when the normalisers changed since the last approved lock, so
//! an expected output can never be updated silently.

use crate::core::{sha256_hex, toolchain_revision, Core};
use fva_schema::{
    Counterexample, Coverage, DiffOutcome, Differential, EvidenceLabel, FvaProverResult, Prover,
    Verdict,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const CONFIG_FILE: &str = "diff.json";
pub const LOCK_FILE: &str = "normalisers.lock";
pub const RUN_FILE: &str = "results/diff-run.json";

/// One side of the comparison.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Target {
    pub name: String,
    /// Where it runs: local, aixemu, vm or ssh. Recorded, not interpreted:
    /// the command carries the mechanism (e.g. `aixemu run ./legacy`).
    #[serde(default = "local")]
    pub kind: String,
    /// argv prefix; the case's args are appended.
    pub command: Vec<String>,
    /// Working directory, relative to the diff config directory.
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

fn local() -> String {
    "local".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct DiffConfig {
    pub oracle: Target,
    pub candidate: Target,
    /// Corpus directory (one JSON case per file), relative to the config.
    #[serde(default = "default_corpus")]
    pub corpus: String,
    /// Normalisers file, relative to the config.
    #[serde(default = "default_normalisers")]
    pub normalisers: String,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_corpus() -> String {
    "corpus".into()
}
fn default_normalisers() -> String {
    "normalisers.json".into()
}
fn default_timeout() -> u64 {
    10
}

/// A corpus case.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Case {
    pub id: String,
    #[serde(default)]
    pub requirement: Option<String>,
    /// Where the case came from: test, record (aixemu), fuzz, scenario.
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub stdin: Option<String>,
    /// Functions the case exercises (links intent candidates, issue #5).
    #[serde(default)]
    pub exercises: Vec<String>,
}

/// One normalisation rule. Every rule states why it is sound: it is an
/// assumption about which differences do not matter.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Rule {
    /// Replace every regex match (Rust regex syntax; `$1` groups allowed).
    Regex {
        pattern: String,
        replace: String,
        reason: String,
    },
    /// Sort lines: for output whose order is unspecified.
    SortLines { reason: String },
    /// Round every decimal number with a fractional part to `digits`.
    FloatDigits { digits: usize, reason: String },
    /// Drop trailing whitespace on each line and at the end.
    TrimTrailingWhitespace { reason: String },
    /// Replace a path prefix (e.g. /usr/lpp/app -> /opt/app).
    PathPrefix {
        from: String,
        to: String,
        reason: String,
    },
    /// Reverse each `width`-byte word (big-endian AIX vs little-endian
    /// Linux binary output). Applied to raw bytes.
    ByteOrder { width: usize, reason: String },
    /// Ignore the channel entirely.
    Ignore { reason: String },
}

impl Rule {
    pub fn reason(&self) -> &str {
        match self {
            Rule::Regex { reason, .. }
            | Rule::SortLines { reason }
            | Rule::FloatDigits { reason, .. }
            | Rule::TrimTrailingWhitespace { reason }
            | Rule::PathPrefix { reason, .. }
            | Rule::ByteOrder { reason, .. }
            | Rule::Ignore { reason } => reason,
        }
    }

    fn label(&self) -> String {
        match self {
            Rule::Regex { pattern, .. } => format!("regex /{pattern}/"),
            Rule::SortLines { .. } => "sort-lines".into(),
            Rule::FloatDigits { digits, .. } => format!("float-digits {digits}"),
            Rule::TrimTrailingWhitespace { .. } => "trim-trailing-whitespace".into(),
            Rule::PathPrefix { from, to, .. } => format!("path-prefix {from} -> {to}"),
            Rule::ByteOrder { width, .. } => format!("byte-order width {width}"),
            Rule::Ignore { .. } => "ignore".into(),
        }
    }

    /// Apply to one channel's bytes.
    pub fn apply(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        let text = || String::from_utf8_lossy(input).into_owned();
        Ok(match self {
            Rule::Regex {
                pattern, replace, ..
            } => {
                let re = regex::Regex::new(pattern)
                    .map_err(|e| format!("bad normaliser regex {pattern:?}: {e}"))?;
                re.replace_all(&text(), replace.as_str())
                    .into_owned()
                    .into_bytes()
            }
            Rule::SortLines { .. } => {
                let t = text();
                let trailing = t.ends_with('\n');
                let mut lines: Vec<&str> = t.lines().collect();
                lines.sort_unstable();
                let mut out = lines.join("\n");
                if trailing {
                    out.push('\n');
                }
                out.into_bytes()
            }
            Rule::FloatDigits { digits, .. } => {
                let re = regex::Regex::new(r"-?\d+\.\d+(?:[eE][-+]?\d+)?").expect("static regex");
                re.replace_all(&text(), |c: &regex::Captures| {
                    c[0].parse::<f64>()
                        .map(|f| format!("{f:.*}", digits))
                        .unwrap_or_else(|_| c[0].to_string())
                })
                .into_owned()
                .into_bytes()
            }
            Rule::TrimTrailingWhitespace { .. } => {
                let t = text();
                let lines: Vec<&str> = t.lines().map(str::trim_end).collect();
                let mut out = lines.join("\n");
                while out.ends_with('\n') {
                    out.pop();
                }
                out.into_bytes()
            }
            Rule::PathPrefix { from, to, .. } => text().replace(from.as_str(), to).into_bytes(),
            Rule::ByteOrder { width, .. } => {
                if *width < 2 || !input.len().is_multiple_of(*width) {
                    return Err(format!(
                        "byte-order width {width} does not divide the {}-byte output",
                        input.len()
                    ));
                }
                input
                    .chunks(*width)
                    .flat_map(|c| c.iter().rev().copied())
                    .collect()
            }
            Rule::Ignore { .. } => Vec::new(),
        })
    }
}

/// The normalisers file: rules per output channel.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Normalisers {
    #[serde(default)]
    pub stdout: Vec<Rule>,
    #[serde(default)]
    pub stderr: Vec<Rule>,
    #[serde(default)]
    pub exit_code: Vec<Rule>,
}

impl Normalisers {
    pub fn validate(&self) -> Result<(), String> {
        for (ch, rules) in self.channels() {
            for (i, r) in rules.iter().enumerate() {
                if r.reason().trim().is_empty() {
                    return Err(format!(
                        "normaliser {ch}#{} ({}) has no reason: every normaliser is an assumption and must say why it is sound",
                        i + 1,
                        r.label()
                    ));
                }
                if let Rule::Regex { pattern, .. } = r {
                    regex::Regex::new(pattern)
                        .map_err(|e| format!("normaliser {ch}#{}: {e}", i + 1))?;
                }
            }
        }
        Ok(())
    }

    fn channels(&self) -> [(&'static str, &Vec<Rule>); 3] {
        [
            ("stdout", &self.stdout),
            ("stderr", &self.stderr),
            ("exit_code", &self.exit_code),
        ]
    }

    /// The assumption lines a result carries (one per rule).
    pub fn assumptions(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (ch, rules) in self.channels() {
            for (i, r) in rules.iter().enumerate() {
                out.push(format!(
                    "normaliser {ch}#{} {}: {}",
                    i + 1,
                    r.label(),
                    r.reason()
                ));
            }
        }
        out
    }

    pub fn apply(&self, channel: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
        let rules = match channel {
            "stdout" => &self.stdout,
            "stderr" => &self.stderr,
            _ => &self.exit_code,
        };
        let mut cur = bytes.to_vec();
        for r in rules {
            cur = r.apply(&cur)?;
        }
        Ok(cur)
    }
}

/// What one target produced for one case.
#[derive(Debug, Clone)]
pub enum Run {
    Output {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        exit_code: i32,
    },
    /// Did not start, timed out or was killed by a signal.
    Failed(String),
}

/// A loaded diff configuration directory.
pub struct DiffSetup {
    pub dir: PathBuf,
    pub config: DiffConfig,
    pub normalisers: Normalisers,
    pub normalisers_sha256: String,
    pub cases: Vec<Case>,
}

impl DiffSetup {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let cfg_path = dir.join(CONFIG_FILE);
        let config: DiffConfig = serde_json::from_str(
            &std::fs::read_to_string(&cfg_path)
                .map_err(|e| format!("cannot read {}: {e}", cfg_path.display()))?,
        )
        .map_err(|e| format!("{}: {e}", cfg_path.display()))?;
        let norm_path = dir.join(&config.normalisers);
        let norm_bytes = std::fs::read(&norm_path)
            .map_err(|e| format!("cannot read {}: {e}", norm_path.display()))?;
        let normalisers: Normalisers = serde_json::from_slice(&norm_bytes)
            .map_err(|e| format!("{}: {e}", norm_path.display()))?;
        normalisers.validate()?;
        let corpus_dir = dir.join(&config.corpus);
        let mut files: Vec<PathBuf> = std::fs::read_dir(&corpus_dir)
            .map_err(|e| format!("cannot read corpus {}: {e}", corpus_dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        let mut cases = Vec::new();
        for f in files {
            let c: Case = serde_json::from_str(
                &std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?,
            )
            .map_err(|e| format!("{}: {e}", f.display()))?;
            if cases.iter().any(|x: &Case| x.id == c.id) {
                return Err(format!("duplicate case id {} ({})", c.id, f.display()));
            }
            cases.push(c);
        }
        if cases.is_empty() {
            return Err(format!("corpus {} has no cases", corpus_dir.display()));
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            config,
            normalisers,
            normalisers_sha256: sha256_hex(&norm_bytes),
            cases,
        })
    }

    /// The approved hash from the lock file, if any.
    pub fn locked_sha256(&self) -> Option<String> {
        let raw = std::fs::read_to_string(self.dir.join(LOCK_FILE)).ok()?;
        let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
        v["sha256"].as_str().map(String::from)
    }

    /// Refuse unless the normalisers match the approved lock.
    pub fn require_locked(&self) -> Result<(), String> {
        match self.locked_sha256() {
            None => Err(format!(
                "normalisers are not locked: review {} and lock it with an approval (fva-mcp diff-lock)",
                self.config.normalisers
            )),
            Some(h) if h != self.normalisers_sha256 => Err(format!(
                "normalisers changed since they were approved (lock {h}, file {}): a normaliser change needs a fresh approval",
                self.normalisers_sha256
            )),
            Some(_) => Ok(()),
        }
    }
}

/// Run one target on one case with a timeout.
pub fn run_target(dir: &Path, t: &Target, case: &Case, timeout: Duration) -> Run {
    let Some((prog, prefix)) = t.command.split_first() else {
        return Run::Failed(format!("target {} has an empty command", t.name));
    };
    let mut cmd = Command::new(prog);
    cmd.args(prefix)
        .args(&case.args)
        .current_dir(t.cwd.as_ref().map_or(dir.to_path_buf(), |c| dir.join(c)))
        .envs(&t.env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Run::Failed(format!("{} did not start: {e}", t.name)),
    };
    let stdin_bytes = case.stdin.clone().unwrap_or_default().into_bytes();
    let mut stdin = child.stdin.take();
    let writer = std::thread::spawn(move || {
        if let Some(s) = stdin.as_mut() {
            let _ = s.write_all(&stdin_bytes);
        }
    });
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut b);
        }
        b
    });
    let err_reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut b);
        }
        b
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => return Run::Failed(format!("{}: wait failed: {e}", t.name)),
        }
    };
    let _ = writer.join();
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    match status {
        None => Run::Failed(format!("{} timed out after {}s", t.name, timeout.as_secs())),
        Some(s) => match s.code() {
            Some(code) => Run::Output {
                stdout,
                stderr,
                exit_code: code,
            },
            None => Run::Failed(format!("{} was killed by a signal", t.name)),
        },
    }
}

/// A line diff of two texts: LCS for outputs up to `limit` lines,
/// otherwise the first differing line with context. Lines prefixed with
/// `-` are the oracle's, `+` the candidate's.
pub fn minimal_diff(oracle: &str, candidate: &str) -> String {
    const LIMIT: usize = 2000;
    let a: Vec<&str> = oracle.lines().collect();
    let b: Vec<&str> = candidate.lines().collect();
    if a.len() > LIMIT || b.len() > LIMIT {
        let i = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
        return format!(
            "first difference at line {}:\n- {}\n+ {}",
            i + 1,
            a.get(i).unwrap_or(&"<end of output>"),
            b.get(i).unwrap_or(&"<end of output>")
        );
    }
    let (n, m) = (a.len(), b.len());
    let mut l = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            l[i][j] = if a[i] == b[j] {
                l[i + 1][j + 1] + 1
            } else {
                l[i + 1][j].max(l[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < n || j < m {
        if i < n && j < m && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if j < m && (i == n || l[i][j + 1] >= l[i + 1][j]) {
            out.push(format!("@{} + {}", j + 1, b[j]));
            j += 1;
        } else {
            out.push(format!("@{} - {}", i + 1, a[i]));
            i += 1;
        }
    }
    out.join("\n")
}

/// The comparison for one case, given both runs.
pub fn compare(
    setup: &DiffSetup,
    case: &Case,
    oracle: &Run,
    candidate: &Run,
    replay: String,
) -> Result<FvaProverResult, String> {
    let differential = |outcome| Differential {
        case_id: case.id.clone(),
        requirement: case.requirement.clone(),
        outcome,
        evidence_label: EvidenceLabel::Tested,
        oracle: setup.config.oracle.name.clone(),
        candidate: setup.config.candidate.name.clone(),
        normalisers_sha256: setup.normalisers_sha256.clone(),
        replay: replay.clone(),
    };
    let input = format!(
        "case {} args {:?}{}",
        case.id,
        case.args,
        case.stdin
            .as_ref()
            .map(|s| format!(" stdin {s:?}"))
            .unwrap_or_default()
    );
    let base = |verdict, summary: String| FvaProverResult {
        verdict,
        prover: Prover {
            name: "fva-diff".into(),
            version: env!("CARGO_PKG_VERSION").into(),
        },
        assumptions: setup.normalisers.assumptions(),
        coverage: Coverage { summary },
        log_path: RUN_FILE.into(),
        counterexample: None,
        gates: vec![],
        differential: None,
    };
    let (o_out, o_err, o_code) = match oracle {
        Run::Failed(why) => {
            let mut r = base(
                Verdict::Unknown,
                format!("oracle produced no reference for case {}: {why}", case.id),
            );
            r.differential = Some(differential(DiffOutcome::OracleFailed));
            return Ok(r);
        }
        Run::Output {
            stdout,
            stderr,
            exit_code,
        } => (stdout, stderr, *exit_code),
    };
    let norm = |ch: &str, b: &[u8]| setup.normalisers.apply(ch, b);
    let mut diffs = Vec::new();
    match candidate {
        Run::Failed(why) => diffs.push(format!("candidate: {why}")),
        Run::Output {
            stdout,
            stderr,
            exit_code,
        } => {
            for (ch, a, b) in [("stdout", o_out, stdout), ("stderr", o_err, stderr)] {
                let (na, nb) = (norm(ch, a)?, norm(ch, b)?);
                if na != nb {
                    diffs.push(format!(
                        "{ch}:\n{}",
                        minimal_diff(&String::from_utf8_lossy(&na), &String::from_utf8_lossy(&nb))
                    ));
                }
            }
            let (ca, cb) = (
                norm("exit_code", o_code.to_string().as_bytes())?,
                norm("exit_code", exit_code.to_string().as_bytes())?,
            );
            if ca != cb {
                diffs.push(format!("exit code: oracle {o_code}, candidate {exit_code}"));
            }
        }
    }
    let scope = format!(
        "case {} under {} declared normaliser(s); tested on this input only",
        case.id,
        setup.normalisers.assumptions().len()
    );
    if diffs.is_empty() {
        let mut r = base(Verdict::Proved, format!("equal: {scope}"));
        r.differential = Some(differential(DiffOutcome::Equal));
        Ok(r)
    } else {
        let mut r = base(Verdict::Failed, format!("diverged: {scope}"));
        r.counterexample = Some(Counterexample {
            input,
            trace: Some(diffs.join("\n")),
            replayable_test: Some(replay.clone()),
        });
        r.differential = Some(differential(DiffOutcome::Diverged));
        Ok(r)
    }
}

/// Run the corpus (or one case) and write results/diff-run.json.
pub fn run(dir: &Path, only_case: Option<&str>) -> Result<serde_json::Value, String> {
    let setup = DiffSetup::load(dir)?;
    setup.require_locked()?;
    let timeout = Duration::from_secs(setup.config.timeout_secs.max(1));
    let mut cases = Vec::new();
    let (mut equal, mut diverged, mut oracle_failed) = (0, 0, 0);
    for case in &setup.cases {
        if only_case.is_some_and(|c| c != case.id) {
            continue;
        }
        let o = run_target(dir, &setup.config.oracle, case, timeout);
        let c = run_target(dir, &setup.config.candidate, case, timeout);
        let replay = format!("fva-mcp diff --config {} --case {}", dir.display(), case.id);
        let r = compare(&setup, case, &o, &c, replay)?;
        let value = serde_json::to_value(&r).map_err(|e| e.to_string())?;
        fva_schema::validate(&value).map_err(|e| {
            format!(
                "internal: result for {} is not schema-valid: {e:?}",
                case.id
            )
        })?;
        match r.differential.as_ref().map(|d| d.outcome) {
            Some(DiffOutcome::Equal) => equal += 1,
            Some(DiffOutcome::Diverged) => diverged += 1,
            _ => oracle_failed += 1,
        }
        cases.push(serde_json::json!({
            "case_id": case.id,
            "requirement": case.requirement,
            "source": case.source,
            "exercises": case.exercises,
            "result": value,
        }));
    }
    if cases.is_empty() {
        return Err(format!("no case {}", only_case.unwrap_or("?")));
    }
    let mut record = serde_json::json!({
        "format": "fva-diff-run",
        "format_version": 1,
        "toolchain_revision": toolchain_revision(),
        "oracle": setup.config.oracle,
        "candidate": setup.config.candidate,
        "normalisers_sha256": setup.normalisers_sha256,
        "summary": {"equal": equal, "diverged": diverged, "oracle_failed": oracle_failed},
        "cases": cases,
    });
    // The run id is derived from the content, so the same inputs and
    // outcomes always cite the same id.
    let body = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
    let run_id = format!("DIFF-{}", &sha256_hex(&body)[..12]);
    record["run_id"] = run_id.clone().into();
    let text = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())? + "\n";
    // A single-case replay never overwrites the full run record.
    if only_case.is_none() {
        let out = dir.join(RUN_FILE);
        std::fs::create_dir_all(out.parent().expect("has parent"))
            .map_err(|e| format!("cannot create results dir: {e}"))?;
        std::fs::write(&out, &text).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
        record["citation"] =
            format!("fva-diff:{run_id} sha256:{}", sha256_hex(text.as_bytes())).into();
    }
    Ok(record)
}

/// Approve the current normalisers (writes the lock). Needs a token for
/// action `lock-normalisers` on the diff directory.
pub fn lock(core: &Core, dir: &Path, token: &str) -> Result<String, String> {
    core.require_approval(token, "lock-normalisers", &dir.display().to_string())?;
    let setup = DiffSetup::load(dir)?;
    let lock = serde_json::json!({
        "sha256": setup.normalisers_sha256,
        "file": setup.config.normalisers,
        "assumptions": setup.normalisers.assumptions(),
    });
    std::fs::write(
        dir.join(LOCK_FILE),
        serde_json::to_string_pretty(&lock).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| format!("cannot write the lock: {e}"))?;
    Ok(format!(
        "normalisers locked ({} rule(s), sha256 {})",
        setup.normalisers.assumptions().len(),
        setup.normalisers_sha256
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(json: &str) -> Rule {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn regex_rule_masks_timestamps() {
        let r = rule(
            r#"{"kind":"regex","pattern":"\\d{2}:\\d{2}:\\d{2}","replace":"<time>","reason":"wall clock"}"#,
        );
        assert_eq!(r.apply(b"at 12:34:56 ok").unwrap(), b"at <time> ok");
    }

    #[test]
    fn sort_lines_keeps_trailing_newline() {
        let r = rule(r#"{"kind":"sort-lines","reason":"hash order"}"#);
        assert_eq!(r.apply(b"b\na\n").unwrap(), b"a\nb\n");
    }

    #[test]
    fn float_digits_rounds() {
        let r = rule(r#"{"kind":"float-digits","digits":2,"reason":"printf differs"}"#);
        assert_eq!(r.apply(b"x=3.14159 n=7").unwrap(), b"x=3.14 n=7");
    }

    #[test]
    fn byte_order_swaps_words_and_rejects_misaligned() {
        let r = rule(r#"{"kind":"byte-order","width":4,"reason":"AIX is big-endian"}"#);
        assert_eq!(r.apply(&[0, 0, 0, 1]).unwrap(), vec![1, 0, 0, 0]);
        assert!(r.apply(&[1, 2, 3]).is_err());
    }

    #[test]
    fn path_prefix_and_trim_and_ignore() {
        let p = rule(
            r#"{"kind":"path-prefix","from":"/usr/lpp/app","to":"/opt/app","reason":"install root"}"#,
        );
        assert_eq!(p.apply(b"/usr/lpp/app/x").unwrap(), b"/opt/app/x");
        let t = rule(r#"{"kind":"trim-trailing-whitespace","reason":"padding"}"#);
        assert_eq!(t.apply(b"a  \nb\n\n").unwrap(), b"a\nb");
        let i = rule(r#"{"kind":"ignore","reason":"diagnostics only"}"#);
        assert!(i.apply(b"anything").unwrap().is_empty());
    }

    #[test]
    fn a_normaliser_without_a_reason_is_refused() {
        let n: Normalisers =
            serde_json::from_str(r#"{"stdout":[{"kind":"sort-lines","reason":"  "}]}"#).unwrap();
        let e = n.validate().unwrap_err();
        assert!(e.contains("no reason"), "{e}");
    }

    #[test]
    fn minimal_diff_shows_only_changed_lines() {
        let d = minimal_diff("a\nb\nc\n", "a\nB\nc\n");
        assert_eq!(d, "@2 + B\n@2 - b");
    }

    fn setup(norm: Normalisers) -> DiffSetup {
        let t = |n: &str| Target {
            name: n.into(),
            kind: "local".into(),
            command: vec!["true".into()],
            cwd: None,
            env: BTreeMap::new(),
        };
        DiffSetup {
            dir: PathBuf::from("."),
            config: DiffConfig {
                oracle: t("legacy"),
                candidate: t("port"),
                corpus: "corpus".into(),
                normalisers: "normalisers.json".into(),
                timeout_secs: 5,
            },
            normalisers: norm,
            normalisers_sha256: "abc".into(),
            cases: vec![],
        }
    }

    fn case() -> Case {
        Case {
            id: "C1".into(),
            requirement: Some("REQ-1".into()),
            source: None,
            args: vec![],
            stdin: None,
            exercises: vec![],
        }
    }

    fn out(s: &str, code: i32) -> Run {
        Run::Output {
            stdout: s.as_bytes().to_vec(),
            stderr: vec![],
            exit_code: code,
        }
    }

    #[test]
    fn outcomes_map_onto_schema_valid_results() {
        let s = setup(Normalisers::default());
        let eq = compare(&s, &case(), &out("x", 0), &out("x", 0), "r".into()).unwrap();
        assert!(matches!(eq.verdict, Verdict::Proved));
        let dv = compare(&s, &case(), &out("x", 0), &out("y", 0), "r".into()).unwrap();
        assert!(matches!(dv.verdict, Verdict::Failed));
        assert!(dv
            .counterexample
            .as_ref()
            .unwrap()
            .trace
            .as_ref()
            .unwrap()
            .contains("+ y"));
        let code = compare(&s, &case(), &out("x", 0), &out("x", 3), "r".into()).unwrap();
        assert!(matches!(code.verdict, Verdict::Failed));
        let of = compare(
            &s,
            &case(),
            &Run::Failed("did not start".into()),
            &out("x", 0),
            "r".into(),
        )
        .unwrap();
        assert!(matches!(of.verdict, Verdict::Unknown));
        for r in [eq, dv, code, of] {
            let v = serde_json::to_value(&r).unwrap();
            fva_schema::validate(&v).unwrap();
            assert_eq!(v["differential"]["evidence_label"], "tested");
        }
    }

    #[test]
    fn normalisers_are_listed_as_assumptions() {
        let n: Normalisers = serde_json::from_str(
            r#"{"stdout":[{"kind":"regex","pattern":"pid \\d+","replace":"pid N","reason":"process ids differ"}]}"#,
        )
        .unwrap();
        let s = setup(n);
        let r = compare(&s, &case(), &out("pid 1", 0), &out("pid 2", 0), "r".into()).unwrap();
        assert!(matches!(r.verdict, Verdict::Proved));
        assert_eq!(r.assumptions.len(), 1);
        assert!(r.assumptions[0].contains("process ids differ"));
    }

    #[test]
    fn timeout_is_oracle_failure_not_equality() {
        let dir = tempfile::tempdir().unwrap();
        let t = Target {
            name: "slow".into(),
            kind: "local".into(),
            command: vec!["sleep".into(), "5".into()],
            cwd: None,
            env: BTreeMap::new(),
        };
        match run_target(dir.path(), &t, &case(), Duration::from_millis(200)) {
            Run::Failed(why) => assert!(why.contains("timed out"), "{why}"),
            other => panic!("expected a failure, got {other:?}"),
        }
    }
}
