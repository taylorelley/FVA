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
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc,
};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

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
    /// Linux binary output). Applied to raw bytes. `target` names the
    /// side that uses the noncanonical order (`"oracle"` or
    /// `"candidate"`); absent or `"both"` keeps the legacy symmetric
    /// behaviour of reversing both outputs.
    ByteOrder {
        width: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        reason: String,
    },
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
            Rule::ByteOrder { width, target, .. } => match target {
                Some(t) => format!("byte-order width {width} target {t}"),
                None => format!("byte-order width {width}"),
            },
            Rule::Ignore { .. } => "ignore".into(),
        }
    }

    /// Apply to one channel's bytes, unconditionally (legacy symmetric
    /// behaviour; a targeted byte-order rule is applied by this call).
    #[allow(dead_code)]
    pub fn apply(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        self.apply_for(None, input)
    }

    /// Apply to one channel's bytes for one side (`"oracle"` /
    /// `"candidate"`). A byte-order rule with a `target` other than
    /// `"both"` is skipped for the other side, so only the target that
    /// uses the noncanonical order is converted.
    pub fn apply_for(&self, side: Option<&str>, input: &[u8]) -> Result<Vec<u8>, String> {
        if let Rule::ByteOrder {
            target: Some(t), ..
        } = self
        {
            if let Some(side) = side {
                if t != "both" && t != side {
                    return Ok(input.to_vec());
                }
            }
        }
        // Text rules require valid UTF-8: lossy conversion would collapse
        // distinct invalid bytes (e.g. 0xff vs 0xfe) into U+FFFD and could
        // manufacture a false equality. Binary output stays available via
        // rules with no text rules declared, and via byte-order / ignore.
        let text = || -> Result<String, String> {
            std::str::from_utf8(input)
                .map(|s| s.to_owned())
                .map_err(|e| {
                    format!(
                        "text normaliser requires valid UTF-8 input ({e}); \
                     use raw comparison or a byte-order/ignore rule for binary output"
                    )
                })
        };
        Ok(match self {
            Rule::Regex {
                pattern, replace, ..
            } => {
                let re = regex::Regex::new(pattern)
                    .map_err(|e| format!("bad normaliser regex {pattern:?}: {e}"))?;
                re.replace_all(&text()?, replace.as_str())
                    .into_owned()
                    .into_bytes()
            }
            Rule::SortLines { .. } => {
                let t = text()?;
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
                apply_float_digits(&text()?, *digits, MAX_NORMALISED_OUTPUT_BYTES)?.into_bytes()
            }
            Rule::TrimTrailingWhitespace { .. } => {
                let t = text()?;
                let lines: Vec<&str> = t.lines().map(str::trim_end).collect();
                let mut out = lines.join("\n");
                while out.ends_with('\n') {
                    out.pop();
                }
                out.into_bytes()
            }
            Rule::PathPrefix { from, to, .. } => text()?.replace(from.as_str(), to).into_bytes(),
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

/// Cumulative budget for float-digits normalisation output, per stream.
/// Collection already bounds raw output; this stops a declared rule
/// (e.g. digits: 10000 over many small tokens) from expanding a stream
/// far past that bound before comparison.
pub const MAX_NORMALISED_OUTPUT_BYTES: usize = MAX_OUTPUT_BYTES_PER_STREAM;

/// Upper bound on the length of `round_decimal_token(token, digits)`
/// without computing it, so the cumulative budget can be checked
/// *before* allocating the rounded token. Tokens the rounder returns
/// unchanged (absurd exponent/digit counts, non-ASCII) bound at their
/// own length.
fn estimated_rounded_token_len(token: &str, digits: usize) -> usize {
    const MAX_SHIFT: i64 = 10_000;
    if !token.is_ascii() || digits > MAX_SHIFT as usize {
        return token.len();
    }
    let (sign_len, body) = match token.strip_prefix('-') {
        Some(rest) => (1usize, rest),
        None => (0usize, token),
    };
    let (mantissa, exp) = match body.find(['e', 'E']) {
        Some(i) => match body[i + 1..].parse::<i64>() {
            Ok(exp) => (&body[..i], exp),
            Err(_) => return token.len(),
        },
        None => (body, 0),
    };
    if !(-MAX_SHIFT..=MAX_SHIFT).contains(&exp) {
        return token.len();
    }
    let Some((int_part, _frac_part)) = mantissa.split_once('.') else {
        return token.len();
    };
    // Integer part: declared digits shifted by a positive exponent,
    // plus one for a rounding carry.
    let int_len = int_part
        .len()
        .saturating_add(exp.max(0) as usize)
        .saturating_add(1)
        .max(1);
    let frac_len = if digits == 0 { 0 } else { digits + 1 };
    sign_len.saturating_add(int_len).saturating_add(frac_len)
}

/// Apply float-digits rounding to a whole text stream under a cumulative
/// output byte budget. Each gap/token append is checked (tokens via a
/// pre-allocation size estimate) so the normalised output never exceeds
/// `budget` bytes; exceeding it is an error, not a truncated compare.
fn apply_float_digits(text: &str, digits: usize, budget: usize) -> Result<String, String> {
    // ASCII digits only: \d also matches non-ASCII digits (e.g.
    // Arabic-Indic), whose multi-byte UTF-8 must not reach the
    // byte-based rounder.
    let re = regex::Regex::new(r"-?[0-9]+\.[0-9]+(?:[eE][-+]?[0-9]+)?").expect("static regex");
    let exceeds = |total: usize, extra: usize| total.checked_add(extra).is_none_or(|t| t > budget);
    let mut out = String::new();
    let mut total = 0usize;
    let mut last = 0usize;
    for m in re.find_iter(text) {
        let gap = &text[last..m.start()];
        let estimate = estimated_rounded_token_len(m.as_str(), digits);
        if exceeds(total, gap.len().saturating_add(estimate)) {
            return Err(format!(
                "float-digits normalisation would exceed output budget ({budget} bytes); \
                 normalised output collection failed"
            ));
        }
        out.push_str(gap);
        total += gap.len();
        let rounded = round_decimal_token(m.as_str(), digits);
        if exceeds(total, rounded.len()) {
            return Err(format!(
                "float-digits normalisation would exceed output budget ({budget} bytes); \
                 normalised output collection failed"
            ));
        }
        out.push_str(&rounded);
        total += rounded.len();
        last = m.end();
    }
    let tail = &text[last..];
    if exceeds(total, tail.len()) {
        return Err(format!(
            "float-digits normalisation would exceed output budget ({budget} bytes); \
             normalised output collection failed"
        ));
    }
    out.push_str(tail);
    Ok(out)
}

/// Round one decimal token to `digits` fractional places using decimal
/// string arithmetic, so significant digits beyond f64 precision stay
/// distinct (e.g. 9007199254740993.0 at digits 0). Half-even rounding at
/// the dropped digit. Tokens with absurd exponents / digit counts are
/// returned unchanged rather than collapsed or expanded without bound.
fn round_decimal_token(token: &str, digits: usize) -> String {
    const MAX_SHIFT: i64 = 10_000;
    // Byte arithmetic below assumes ASCII digits; leave anything else
    // (e.g. non-ASCII digit classes) unchanged.
    if !token.is_ascii() {
        return token.to_string();
    }
    let (sign, body) = match token.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", token),
    };
    let (mantissa, exp) = match body.find(['e', 'E']) {
        Some(i) => {
            let Ok(exp) = body[i + 1..].parse::<i64>() else {
                return token.to_string();
            };
            (&body[..i], exp)
        }
        None => (body, 0),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((a, b)) => (a, b),
        None => return token.to_string(),
    };
    // Range check, not exp.abs(): i64::MIN.abs() would overflow-panic.
    if digits > MAX_SHIFT as usize || !(-MAX_SHIFT..=MAX_SHIFT).contains(&exp) {
        return token.to_string();
    }
    let frac_len = frac_part.len() as i64;
    let mut all = String::with_capacity(int_part.len() + frac_part.len());
    all.push_str(int_part);
    all.push_str(frac_part);
    let digits_str = all.trim_start_matches('0');
    let format_fixed = |rounded: &str| -> String {
        if digits == 0 {
            return format!("{sign}{rounded}");
        }
        let padded = if rounded.len() <= digits {
            format!("{}{rounded}", "0".repeat(digits + 1 - rounded.len()))
        } else {
            rounded.to_string()
        };
        let split = padded.len() - digits;
        format!("{sign}{}.{}", &padded[..split], &padded[split..])
    };
    if digits_str.is_empty() {
        return format_fixed("0");
    }
    // value = digits_str * 10^(exp - frac_len); rounded integer at scale
    // 10^-digits is round(digits_str * 10^shift).
    let shift = exp - frac_len + digits as i64;
    if shift >= 0 {
        if shift > MAX_SHIFT {
            return token.to_string();
        }
        return format_fixed(&format!("{}{}", digits_str, "0".repeat(shift as usize)));
    }
    let drop = (-shift) as usize;
    let keep_len = digits_str.len() as i64 - drop as i64;
    let (first_dropped, rest_nonzero, keep_odd) = if keep_len >= 0 {
        let k = keep_len as usize;
        let first = digits_str.as_bytes()[k];
        let rest = digits_str.as_bytes()[k + 1..].iter().any(|&b| b != b'0');
        let odd = k > 0 && (digits_str.as_bytes()[k - 1] - b'0') % 2 == 1;
        (first, rest, odd)
    } else {
        // Logical dropped field is leading zeros followed by all digits:
        // its first digit is 0, so it can never round up.
        (b'0', digits_str.bytes().any(|b| b != b'0'), false)
    };
    let increment = first_dropped > b'5' || (first_dropped == b'5' && (rest_nonzero || keep_odd));
    let keep = if keep_len > 0 {
        &digits_str[..keep_len as usize]
    } else {
        ""
    };
    let rounded = if increment {
        increment_decimal(keep)
    } else if keep.is_empty() {
        "0".to_string()
    } else {
        keep.to_string()
    };
    format_fixed(&rounded)
}

fn increment_decimal(s: &str) -> String {
    let mut bytes: Vec<u8> = s.bytes().collect();
    let mut i = bytes.len();
    loop {
        if i == 0 {
            bytes.insert(0, b'1');
            break;
        }
        i -= 1;
        if bytes[i] == b'9' {
            bytes[i] = b'0';
        } else {
            bytes[i] += 1;
            break;
        }
    }
    String::from_utf8(bytes).expect("digits are ASCII")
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
                if let Rule::ByteOrder {
                    target: Some(t), ..
                } = r
                {
                    if !matches!(t.as_str(), "oracle" | "candidate" | "both") {
                        return Err(format!(
                            "normaliser {ch}#{}: byte-order target {t:?} must be \"oracle\", \"candidate\" or \"both\"",
                            i + 1
                        ));
                    }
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

    #[allow(dead_code)]
    pub fn apply(&self, channel: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
        self.apply_for(channel, None, bytes)
    }

    /// Apply a channel's rules for one side. Targeted byte-order rules
    /// apply only to their named side; every other rule is symmetric.
    pub fn apply_for(
        &self,
        channel: &str,
        side: Option<&str>,
        bytes: &[u8],
    ) -> Result<Vec<u8>, String> {
        let rules = match channel {
            "stdout" => &self.stdout,
            "stderr" => &self.stderr,
            _ => &self.exit_code,
        };
        let mut cur = bytes.to_vec();
        for r in rules {
            cur = r.apply_for(side, &cur)?;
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

    /// Digest of the whole corpus (ids, args, stdin, requirements,
    /// exercises, in file order). Recorded in the run record so a later
    /// exporter can verify the record describes the current snapshot.
    pub fn corpus_sha256(&self) -> String {
        let bytes = serde_json::to_vec(&self.cases).unwrap_or_default();
        sha256_hex(&bytes)
    }

    /// Digest of one case's full identity.
    pub fn case_sha256(case: &Case) -> String {
        let bytes = serde_json::to_vec(case).unwrap_or_default();
        sha256_hex(&bytes)
    }

    /// Digest of the target/config identity (commands, corpus and
    /// normalisers paths, timeout) recorded in the run record.
    pub fn config_sha256(&self) -> String {
        let v = serde_json::json!({
            "oracle": self.config.oracle,
            "candidate": self.config.candidate,
            "corpus": self.config.corpus,
            "normalisers": self.config.normalisers,
            "timeout_secs": self.config.timeout_secs,
        });
        sha256_hex(&serde_json::to_vec(&v).unwrap_or_default())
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

/// Per-stream output budget for one target run. Readers stop storing
/// past this; the target is stopped and the run fails collection rather
/// than comparing truncated output as if it were complete.
pub const MAX_OUTPUT_BYTES_PER_STREAM: usize = 16 * 1024 * 1024;

/// How long to wait for reader threads to see EOF after the target is
/// done (or killed) before killing the process group / giving up on
/// them. Bounds the return after a timeout even if a descendant that
/// escaped the process group still holds a pipe.
const READER_GRACE: Duration = Duration::from_secs(1);
const READER_GRACE_AFTER_EXIT: Duration = Duration::from_secs(2);

/// Stop the target and, on Unix, its whole process group (the child is
/// spawned as a group leader), so descendants inheriting the pipes do
/// not keep the readers blocked. Falls back to killing the direct
/// child elsewhere or if the group is already gone.
/// Deadline for one external kill program; a stalled kill must not
/// stall the caller's cleanup grace timers.
const KILL_PROGRAM_TIMEOUT: Duration = Duration::from_millis(500);

/// Run one kill program (`kill -KILL -<pgid>`) under a deadline: poll
/// `try_wait`, and on expiry kill the kill-process itself and reap it
/// within a second short deadline before giving up on it. Returns true
/// only when the program ran and succeeded.
#[cfg(unix)]
fn run_kill_program_bounded(prog: &str, pgid: &str, timeout: Duration) -> bool {
    let mut killer = match Command::new(prog)
        .args(["-KILL", pgid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(k) => k,
        Err(_) => return false,
    };
    let deadline = Instant::now() + timeout;
    loop {
        match killer.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() >= deadline => {
                let _ = killer.kill();
                // Reap the killed kill-process, itself bounded.
                let reap_deadline = Instant::now() + timeout;
                loop {
                    match killer.try_wait() {
                        Ok(Some(_)) | Err(_) => return false,
                        Ok(None) if Instant::now() >= reap_deadline => return false,
                        Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => return false,
        }
    }
}

fn kill_target_tree(child: &mut Child) {
    #[cfg(unix)]
    if kill_target_tree_bounded(child, &["/bin/kill", "kill"], KILL_PROGRAM_TIMEOUT) {
        return;
    }
    let _ = child.kill();
}

/// Bounded group kill over an explicit program list (production:
/// `/bin/kill` first, then PATH `kill` — absolute path first because a
/// bare `kill` resolves through PATH, which a configured target's
/// environment could hijack), with the direct-child fallback. Returns
/// true only when a kill program succeeded.
fn kill_target_tree_bounded(child: &mut Child, programs: &[&str], timeout: Duration) -> bool {
    #[cfg(unix)]
    {
        let pgid = format!("-{}", child.id());
        for prog in programs {
            if run_kill_program_bounded(prog, &pgid, timeout) {
                return true;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (programs, timeout);
    let _ = child.kill();
    false
}

/// How a bounded reader finished. EOF is the only outcome whose bytes
/// may be compared as complete; overflow and read errors (including a
/// disconnected reader) are collection failures.
#[derive(Debug)]
enum ReaderOutcomeKind {
    Eof,
    Overflow,
    ReadError(String),
}

#[derive(Debug)]
struct ReaderMessage {
    bytes: Vec<u8>,
    kind: ReaderOutcomeKind,
}

/// Spawn a bounded reader: stores at most `limit` bytes, flags overflow
/// (shared, so the wait loop can stop the target promptly) and then
/// drains-and-discards so the target does not block on a full pipe
/// before the kill lands. Sends a `ReaderMessage` distinguishing EOF,
/// overflow and read error on the channel.
fn spawn_bounded_reader<R: Read + Send + 'static>(
    mut pipe: R,
    limit: usize,
    overflow: Arc<AtomicBool>,
) -> mpsc::Receiver<ReaderMessage> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut over = false;
        let mut kind = ReaderOutcomeKind::Eof;
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if !over {
                        kind = ReaderOutcomeKind::ReadError(format!("pipe read error: {e}"));
                    }
                    break;
                }
                Ok(n) => {
                    if over {
                        continue;
                    }
                    if buf.len() + n > limit {
                        over = true;
                        overflow.store(true, Ordering::SeqCst);
                        kind = ReaderOutcomeKind::Overflow;
                        let keep = limit.saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..keep]);
                    } else {
                        buf.extend_from_slice(&chunk[..n]);
                    }
                }
            }
        }
        let _ = tx.send(ReaderMessage { bytes: buf, kind });
    });
    rx
}

fn collect_reader(
    rx: &mpsc::Receiver<ReaderMessage>,
    slot: &mut Option<ReaderMessage>,
    deadline: Instant,
) {
    if slot.is_some() {
        return;
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(remaining.min(Duration::from_millis(20))) {
        Ok(v) => *slot = Some(v),
        // A reader that died without reporting is a collection error,
        // never an empty-but-complete stream.
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            *slot = Some(ReaderMessage {
                bytes: Vec::new(),
                kind: ReaderOutcomeKind::ReadError("reader disconnected".into()),
            })
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {}
    }
}

/// Run one target on one case with a timeout.
pub fn run_target(dir: &Path, t: &Target, case: &Case, timeout: Duration) -> Run {
    run_target_bounded(dir, t, case, timeout, MAX_OUTPUT_BYTES_PER_STREAM)
}

fn run_target_bounded(
    dir: &Path,
    t: &Target,
    case: &Case,
    timeout: Duration,
    max_output: usize,
) -> Run {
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
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Run::Failed(format!("{} did not start: {e}", t.name)),
    };
    let stdin_bytes = case.stdin.clone().unwrap_or_default().into_bytes();
    let mut stdin = child.stdin.take();
    // Detached on purpose: a writer blocked on a pipe whose read end a
    // surviving descendant holds must not block the (bounded) return.
    // It ends with EPIPE once every read end is gone.
    std::thread::spawn(move || {
        if let Some(s) = stdin.as_mut() {
            let _ = s.write_all(&stdin_bytes);
        }
    });
    let overflow = Arc::new(AtomicBool::new(false));
    let out_rx = match child.stdout.take() {
        Some(p) => spawn_bounded_reader(p, max_output, overflow.clone()),
        None => {
            let (tx, rx) = mpsc::channel();
            let _ = tx.send(ReaderMessage {
                bytes: Vec::new(),
                kind: ReaderOutcomeKind::Eof,
            });
            rx
        }
    };
    let err_rx = match child.stderr.take() {
        Some(p) => spawn_bounded_reader(p, max_output, overflow.clone()),
        None => {
            let (tx, rx) = mpsc::channel();
            let _ = tx.send(ReaderMessage {
                bytes: Vec::new(),
                kind: ReaderOutcomeKind::Eof,
            });
            rx
        }
    };
    let start = Instant::now();
    let mut failure: Option<String> = None;
    let mut kill_started: Option<Instant> = None;
    let mut status = None;
    loop {
        match child.try_wait() {
            Ok(Some(s)) => {
                status = Some(s);
                break;
            }
            Ok(None) => {
                if failure.is_none() && overflow.load(Ordering::SeqCst) {
                    failure = Some(format!(
                        "{} exceeded output budget ({} bytes per stream); output collection failed",
                        t.name, max_output
                    ));
                } else if failure.is_none() && start.elapsed() > timeout {
                    failure = Some(format!("{} timed out after {}s", t.name, timeout.as_secs()));
                }
                if failure.is_some() && kill_started.is_none() {
                    kill_target_tree(&mut child);
                    kill_started = Some(Instant::now());
                }
                if let Some(k) = kill_started {
                    if k.elapsed() > READER_GRACE {
                        // Kill did not reap the child promptly; stop
                        // waiting on it (failure reason already set).
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Run::Failed(format!("{}: wait failed: {e}", t.name)),
        }
    }
    // Collect readers with a bounded wait. If the child exited on its
    // own while a descendant still holds a pipe, kill the group once
    // and wait a further grace; a descendant that escaped the group
    // then costs at most one more grace before we return a collection
    // failure (or the timeout/budget failure already determined).
    let mut out_slot: Option<ReaderMessage> = None;
    let mut err_slot: Option<ReaderMessage> = None;
    let mut deadline = Instant::now()
        + if kill_started.is_some() {
            READER_GRACE
        } else {
            READER_GRACE_AFTER_EXIT
        };
    let mut group_killed_after_exit = kill_started.is_some();
    loop {
        collect_reader(&out_rx, &mut out_slot, deadline);
        collect_reader(&err_rx, &mut err_slot, deadline);
        if out_slot.is_some() && err_slot.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            if group_killed_after_exit {
                break;
            }
            group_killed_after_exit = true;
            kill_target_tree(&mut child);
            deadline = Instant::now() + READER_GRACE;
            continue;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let budget_failure = failure.clone().filter(|_| overflow.load(Ordering::SeqCst));
    if let Some(why) = budget_failure {
        return Run::Failed(why);
    }
    if out_slot.is_none() || err_slot.is_none() {
        return Run::Failed(failure.unwrap_or_else(|| {
            format!(
                "{} output collection did not finish after the target exited",
                t.name
            )
        }));
    }
    let out_msg = out_slot.expect("checked");
    let err_msg = err_slot.expect("checked");
    // A read error (or a reader that vanished) means the collected
    // prefix may be incomplete: fail collection, never compare it.
    for (channel, msg) in [("stdout", &out_msg), ("stderr", &err_msg)] {
        if let ReaderOutcomeKind::ReadError(why) = &msg.kind {
            return Run::Failed(format!(
                "{} output collection failed: {channel} {why}",
                t.name
            ));
        }
    }
    if matches!(out_msg.kind, ReaderOutcomeKind::Overflow)
        || matches!(err_msg.kind, ReaderOutcomeKind::Overflow)
    {
        return Run::Failed(format!(
            "{} exceeded output budget ({} bytes per stream); output collection failed",
            t.name, max_output
        ));
    }
    let ReaderMessage { bytes: stdout, .. } = out_msg;
    let ReaderMessage { bytes: stderr, .. } = err_msg;
    if let Some(why) = failure {
        return Run::Failed(why);
    }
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
fn describe_byte(b: u8) -> String {
    let named = match b {
        b'\n' => "newline",
        b'\r' => "carriage-return",
        b'\t' => "tab",
        _ => "",
    };
    if named.is_empty() && b.is_ascii_graphic() {
        format!("0x{b:02x} ({})", (b as char))
    } else if named.is_empty() {
        format!("0x{b:02x}")
    } else {
        format!("0x{b:02x} ({named})")
    }
}

/// Byte-aware description of the first difference between two outputs,
/// for differences a line diff cannot represent (a missing final
/// newline, distinct binary bytes). Shows the offset, both bytes in
/// hex, and both lengths.
pub fn byte_diff_description(oracle: &[u8], candidate: &[u8]) -> String {
    let i = oracle
        .iter()
        .zip(candidate.iter())
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| oracle.len().min(candidate.len()));
    let describe = |bytes: &[u8]| match bytes.get(i) {
        Some(&b) => describe_byte(b),
        None => "end of output".to_string(),
    };
    let mut out = format!(
        "byte difference at offset {i}: oracle {} (length {}), candidate {} (length {})",
        describe(oracle),
        oracle.len(),
        describe(candidate),
        candidate.len()
    );
    let (short, long) = if oracle.len() <= candidate.len() {
        (oracle, candidate)
    } else {
        (candidate, oracle)
    };
    if i == short.len()
        && long.len() > short.len()
        && long[short.len()..].iter().all(|&b| b == b'\n')
    {
        out.push_str(
            "; trailing-newline difference: one output is a prefix of the other except for \
             trailing newline byte(s)",
        );
    }
    out
}

pub fn minimal_diff(oracle: &str, candidate: &str) -> String {
    const LIMIT: usize = 2000;
    let a: Vec<&str> = oracle.lines().collect();
    let b: Vec<&str> = candidate.lines().collect();
    if a == b && oracle != candidate {
        // Identical lines but different bytes (e.g. trailing newline):
        // the line diff would be empty, so describe the byte difference.
        return byte_diff_description(oracle.as_bytes(), candidate.as_bytes());
    }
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
    let joined = out.join("\n");
    if joined.is_empty() && oracle != candidate {
        return byte_diff_description(oracle.as_bytes(), candidate.as_bytes());
    }
    joined
}

/// Shell-quote one argument for a generated replay command: unchanged
/// when it is already a safe bare word, single-quoted otherwise.
pub fn shell_quote(arg: &str) -> String {
    fn safe(b: u8) -> bool {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'-' | b'.' | b'/' | b':' | b'@' | b'%' | b'+' | b'=' | b','
            )
    }
    if !arg.is_empty() && arg.bytes().all(safe) {
        return arg.to_string();
    }
    format!("'{}'", arg.replace('\'', r"'\''"))
}

/// The replay command for one case, with each argument shell-quoted so
/// the pasted command keeps the config path and case id intact.
pub fn replay_command(dir: &Path, case_id: &str) -> String {
    format!(
        "fva-mcp diff --config {} --case {}",
        shell_quote(&dir.display().to_string()),
        shell_quote(case_id)
    )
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
    let norm_oracle = |ch: &str, b: &[u8]| setup.normalisers.apply_for(ch, Some("oracle"), b);
    let norm_candidate = |ch: &str, b: &[u8]| setup.normalisers.apply_for(ch, Some("candidate"), b);
    let mut diffs = Vec::new();
    match candidate {
        Run::Failed(why) => diffs.push(format!("candidate: {why}")),
        Run::Output {
            stdout,
            stderr,
            exit_code,
        } => {
            for (ch, a, b) in [("stdout", o_out, stdout), ("stderr", o_err, stderr)] {
                let (na, nb) = (norm_oracle(ch, a)?, norm_candidate(ch, b)?);
                if na != nb {
                    let line =
                        minimal_diff(&String::from_utf8_lossy(&na), &String::from_utf8_lossy(&nb));
                    let body = if line.is_empty() {
                        byte_diff_description(&na, &nb)
                    } else if std::str::from_utf8(&na).is_err() || std::str::from_utf8(&nb).is_err()
                    {
                        format!("{line}\n{}", byte_diff_description(&na, &nb))
                    } else {
                        line
                    };
                    diffs.push(format!("{ch}:\n{body}"));
                }
            }
            let (ca, cb) = (
                norm_oracle("exit_code", o_code.to_string().as_bytes())?,
                norm_candidate("exit_code", exit_code.to_string().as_bytes())?,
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
        let replay = replay_command(dir, &case.id);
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
            "case_sha256": DiffSetup::case_sha256(case),
            "requirement": case.requirement,
            "source": case.source,
            "exercises": case.exercises,
            "result": value,
        }));
    }
    if cases.is_empty() {
        return Err(format!("no case {}", only_case.unwrap_or("?")));
    }
    // Binding fields (additive): normaliser digest plus corpus/config
    // digests and the included case ids, so an exporter can verify this
    // record describes the snapshot it is about to seal.
    let included_case_ids: Vec<&str> = setup
        .cases
        .iter()
        .filter(|c| only_case.is_none_or(|only| c.id == only))
        .map(|c| c.id.as_str())
        .collect();
    let mut record = serde_json::json!({
        "format": "fva-diff-run",
        "format_version": 1,
        "toolchain_revision": toolchain_revision(),
        "oracle": setup.config.oracle,
        "candidate": setup.config.candidate,
        "corpus": setup.config.corpus,
        "normalisers": setup.config.normalisers,
        "normalisers_sha256": setup.normalisers_sha256,
        "config_sha256": setup.config_sha256(),
        "corpus_sha256": setup.corpus_sha256(),
        "case_ids": included_case_ids,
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
/// action `lock-normalisers` on the diff directory, minted bound to the
/// reviewed normalisers digest: the digest is recomputed here and a
/// mismatch (normalisers edited between review and locking, or a legacy
/// directory-only token) is refused before anything is written.
pub fn lock(core: &Core, dir: &Path, token: &str) -> Result<String, String> {
    let setup = DiffSetup::load(dir)?;
    core.require_approval_bound(
        token,
        "lock-normalisers",
        &dir.display().to_string(),
        &setup.normalisers_sha256,
    )?;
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
    fn text_rules_reject_invalid_utf8_instead_of_collapsing_bytes() {
        for json in [
            r#"{"kind":"regex","pattern":"x","replace":"y","reason":"r"}"#,
            r#"{"kind":"sort-lines","reason":"r"}"#,
            r#"{"kind":"float-digits","digits":0,"reason":"r"}"#,
            r#"{"kind":"trim-trailing-whitespace","reason":"r"}"#,
            r#"{"kind":"path-prefix","from":"a","to":"b","reason":"r"}"#,
        ] {
            let r = rule(json);
            assert!(r.apply(&[0xff]).is_err(), "{json}");
            assert!(r.apply(&[0xfe]).is_err(), "{json}");
        }
        // Raw rules stay available for binary output.
        let bo = rule(r#"{"kind":"byte-order","width":2,"reason":"r"}"#);
        assert_eq!(bo.apply(&[0xff, 0x00]).unwrap(), vec![0x00, 0xff]);
        let ig = rule(r#"{"kind":"ignore","reason":"r"}"#);
        assert!(ig.apply(&[0xff]).unwrap().is_empty());
    }

    #[test]
    fn float_digits_rounds_decimal_text_without_losing_integer_precision() {
        let r0 = rule(r#"{"kind":"float-digits","digits":0,"reason":"r"}"#);
        assert_eq!(
            r0.apply(b"9007199254740992.0 9007199254740993.0").unwrap(),
            b"9007199254740992 9007199254740993"
        );
        let r2 = rule(r#"{"kind":"float-digits","digits":2,"reason":"r"}"#);
        assert_eq!(r2.apply(b"1.2345e2 x=3.14159").unwrap(), b"123.45 x=3.14");
        // Half-even at the dropped digit, matching printf-style rounding.
        assert_eq!(r0.apply(b"2.5 3.5 -2.5 9.99").unwrap(), b"2 4 -2 10");
    }

    #[test]
    fn float_digits_leaves_non_ascii_digits_and_extreme_exponents_unchanged() {
        let r1 = rule(r#"{"kind":"float-digits","digits":1,"reason":"r"}"#);
        // Arabic-Indic digit: not an ASCII decimal token; must not panic.
        assert_eq!(r1.apply("1.٢".as_bytes()).unwrap(), "1.٢".as_bytes());
        assert_eq!(r1.apply(b"1.5 2.5").unwrap(), b"1.5 2.5");
        let r0 = rule(r#"{"kind":"float-digits","digits":0,"reason":"r"}"#);
        // i64::MIN exponent: exp.abs() would overflow-panic in debug.
        assert_eq!(
            r0.apply(b"1.0e-9223372036854775808 x").unwrap(),
            b"1.0e-9223372036854775808 x"
        );
        assert_eq!(r0.apply(b"2.5 3.5").unwrap(), b"2 4");
    }

    #[test]
    fn float_digits_enforces_cumulative_output_budget() {
        // Repeated 1.0 tokens at digits 10000 would expand ~3000x; a
        // small internal budget must error before allocating that.
        let input = "1.0 ".repeat(100);
        let err = apply_float_digits(&input, 10_000, 1024).unwrap_err();
        assert!(err.contains("output budget"), "{err}");
        // Under budget the same rule still works.
        assert_eq!(apply_float_digits("1.0 2.5", 2, 1024).unwrap(), "1.00 2.50");
        // Public path: default budget rejects the expansion too.
        let r = rule(r#"{"kind":"float-digits","digits":10000,"reason":"r"}"#).apply(b"1.0");
        assert_eq!(r.unwrap().len(), 10_002);
    }

    #[cfg(unix)]
    #[test]
    fn stalled_kill_program_is_bounded_and_falls_back_to_child_kill() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake_kill = dir.path().join("fake-kill");
        std::fs::write(&fake_kill, "#!/bin/sh\nsleep 10\n").unwrap();
        std::fs::set_permissions(&fake_kill, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut child = Command::new("sleep")
            .arg("10")
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        let killed_group = kill_target_tree_bounded(
            &mut child,
            &[fake_kill.to_str().unwrap()],
            Duration::from_millis(150),
        );
        assert!(!killed_group);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "kill helper must be bounded: {:?}",
            start.elapsed()
        );
        // Direct-child fallback must have stopped the target.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match child.try_wait().unwrap() {
                Some(_) => break,
                None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                None => panic!("target child was not killed by the fallback"),
            }
        }
    }

    #[test]
    fn reader_read_error_and_disconnect_are_collection_failures_not_eof() {
        struct PrefixThenError<'a> {
            data: &'a [u8],
            sent: bool,
        }
        impl Read for PrefixThenError<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.sent {
                    return Err(std::io::Error::other("boom"));
                }
                self.sent = true;
                buf[..self.data.len()].copy_from_slice(self.data);
                Ok(self.data.len())
            }
        }
        let rx = spawn_bounded_reader(
            PrefixThenError {
                data: b"partial",
                sent: false,
            },
            1024,
            Arc::new(AtomicBool::new(false)),
        );
        let msg = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("reader must report its outcome");
        assert!(
            matches!(msg.kind, ReaderOutcomeKind::ReadError(_)),
            "{msg:?}"
        );
        assert_eq!(msg.bytes, b"partial");

        // Disconnected channel at the receive site: collection error,
        // not an empty (complete) stream.
        let (tx, rx) = mpsc::channel::<ReaderMessage>();
        drop(tx);
        let mut slot: Option<ReaderMessage> = None;
        collect_reader(&rx, &mut slot, Instant::now() + Duration::from_secs(1));
        let slot = slot.expect("disconnect must fill the slot");
        assert!(
            matches!(slot.kind, ReaderOutcomeKind::ReadError(_)),
            "{slot:?}"
        );
        assert!(slot.bytes.is_empty());
    }

    #[test]
    fn byte_order_can_target_only_the_oracle() {
        let n: Normalisers = serde_json::from_str(
            r#"{"stdout":[{"kind":"byte-order","width":4,"target":"oracle","reason":"AIX big-endian"}]}"#,
        )
        .unwrap();
        let s = setup(n);
        let oracle = Run::Output {
            stdout: vec![0, 0, 0, 1],
            stderr: vec![],
            exit_code: 0,
        };
        let candidate = Run::Output {
            stdout: vec![1, 0, 0, 0],
            stderr: vec![],
            exit_code: 0,
        };
        let r = compare(&s, &case(), &oracle, &candidate, "r".into()).unwrap();
        assert!(matches!(r.verdict, Verdict::Proved), "{r:?}");
        // Candidate-targeted conversion works the other way round.
        let nc: Normalisers = serde_json::from_str(
            r#"{"stdout":[{"kind":"byte-order","width":4,"target":"candidate","reason":"port is big-endian"}]}"#,
        )
        .unwrap();
        let sc = setup(nc);
        let swapped = compare(&sc, &case(), &candidate, &oracle, "r".into()).unwrap();
        assert!(matches!(swapped.verdict, Verdict::Proved), "{swapped:?}");
        // Identical raw bytes diverge once only the candidate is converted.
        let unswapped = compare(&sc, &case(), &oracle, &oracle, "r".into()).unwrap();
        assert!(
            matches!(unswapped.verdict, Verdict::Failed),
            "{unswapped:?}"
        );
        // Absent target keeps legacy symmetric behaviour (both reversed,
        // so a BE/LE pair still diverges).
        let n2: Normalisers = serde_json::from_str(
            r#"{"stdout":[{"kind":"byte-order","width":4,"reason":"AIX big-endian"}]}"#,
        )
        .unwrap();
        let s2 = setup(n2);
        let r2 = compare(&s2, &case(), &oracle, &candidate, "r".into()).unwrap();
        assert!(matches!(r2.verdict, Verdict::Failed), "{r2:?}");
        // Invalid target names are refused at validation.
        let bad: Normalisers = serde_json::from_str(
            r#"{"stdout":[{"kind":"byte-order","width":4,"target":"sideways","reason":"r"}]}"#,
        )
        .unwrap();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn trailing_newline_and_binary_diffs_are_shown_in_counterexample() {
        let d = minimal_diff("x\n", "x");
        assert!(d.contains("byte"), "{d}");
        assert!(d.contains("offset 1"), "{d}");
        assert_eq!(minimal_diff("x\n", "x\n"), "");
        let s = setup(Normalisers::default());
        let a = Run::Output {
            stdout: vec![0xff],
            stderr: vec![],
            exit_code: 0,
        };
        let b = Run::Output {
            stdout: vec![0xfe],
            stderr: vec![],
            exit_code: 0,
        };
        let r = compare(&s, &case(), &a, &b, "r".into()).unwrap();
        assert!(matches!(r.verdict, Verdict::Failed));
        let trace = r.counterexample.unwrap().trace.unwrap();
        assert!(trace.contains("0xff"), "{trace}");
        assert!(trace.contains("0xfe"), "{trace}");
    }

    #[test]
    fn replay_command_shell_quotes_config_and_case() {
        assert_eq!(
            replay_command(Path::new("my port/diff"), "a b"),
            "fva-mcp diff --config 'my port/diff' --case 'a b'"
        );
        assert_eq!(
            replay_command(Path::new("diff"), "tabs"),
            "fva-mcp diff --config diff --case tabs"
        );
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn output_budget_fails_instead_of_comparing_truncated_output() {
        let dir = tempfile::tempdir().unwrap();
        let t = Target {
            name: "loud".into(),
            kind: "local".into(),
            command: vec!["yes".into()],
            cwd: None,
            env: BTreeMap::new(),
        };
        let start = Instant::now();
        match run_target_bounded(dir.path(), &t, &case(), Duration::from_secs(10), 8192) {
            Run::Failed(why) => assert!(why.contains("output budget"), "{why}"),
            other => panic!("expected budget failure, got {other:?}"),
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_descendants_holding_pipes() {
        let dir = tempfile::tempdir().unwrap();
        let t = Target {
            name: "wrapper".into(),
            kind: "local".into(),
            command: vec!["sh".into(), "-c".into(), "sleep 10 & wait".into()],
            cwd: None,
            env: BTreeMap::new(),
        };
        let start = Instant::now();
        match run_target(dir.path(), &t, &case(), Duration::from_millis(200)) {
            Run::Failed(why) => assert!(why.contains("timed out"), "{why}"),
            other => panic!("expected timeout, got {other:?}"),
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn timeout_returns_even_if_descendant_escapes_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let t = Target {
            name: "wrapper".into(),
            kind: "local".into(),
            command: vec!["sh".into(), "-c".into(), "setsid sleep 10 & wait".into()],
            cwd: None,
            env: BTreeMap::new(),
        };
        let start = Instant::now();
        match run_target(dir.path(), &t, &case(), Duration::from_millis(200)) {
            Run::Failed(why) => assert!(why.contains("timed out"), "{why}"),
            other => panic!("expected timeout, got {other:?}"),
        }
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn corpus_and_config_digests_bind_run_record_to_snapshot_inputs() {
        let mut s = setup(Normalisers::default());
        s.cases = vec![case()];
        let corpus = s.corpus_sha256();
        let config = s.config_sha256();
        assert_eq!(corpus.len(), 64);
        assert_eq!(config.len(), 64);
        s.cases[0].stdin = Some("changed".into());
        assert_ne!(s.corpus_sha256(), corpus);
        assert_ne!(
            DiffSetup::case_sha256(&s.cases[0]),
            DiffSetup::case_sha256(&case())
        );
        assert_eq!(s.config_sha256(), config);
        s.config.timeout_secs = 9;
        assert_ne!(s.config_sha256(), config);
    }

    fn minimal_diff_dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::create_dir_all(p.join("corpus")).unwrap();
        std::fs::write(
            p.join("corpus/c1.json"),
            r#"{"id":"C1","args":[],"stdin":"x"}"#,
        )
        .unwrap();
        std::fs::write(
            p.join(CONFIG_FILE),
            r#"{"oracle":{"name":"legacy","command":["true"]},"candidate":{"name":"port","command":["true"]}}"#,
        )
        .unwrap();
        std::fs::write(p.join("normalisers.json"), "{}").unwrap();
        d
    }

    fn core_with_secret(dir: &Path) -> Core {
        let secret_path = dir.join("secret");
        std::fs::write(&secret_path, "lock-test-secret").unwrap();
        Core {
            open_pdd: PathBuf::from("open-pdd"),
            secret_path,
        }
    }

    #[test]
    fn lock_refuses_a_token_not_bound_to_the_normalisers_digest() {
        let d = minimal_diff_dir();
        let core = core_with_secret(d.path());
        // Legacy directory-only token: must no longer authorise a lock.
        let legacy = core
            .issue_token("lock-normalisers", &d.path().display().to_string())
            .unwrap();
        let err = lock(&core, d.path(), &legacy).unwrap_err();
        assert!(err.contains("refused"), "{err}");
        assert!(
            !d.path().join(LOCK_FILE).is_file(),
            "no lock may be written"
        );
        // Bound to the reviewed digest: locks. Bound to another digest
        // (normalisers edited after review): refused, lock untouched.
        let target = d.path().display().to_string();
        let bound = core
            .issue_token_bound(
                "lock-normalisers",
                &target,
                &DiffSetup::load(d.path()).unwrap().normalisers_sha256,
            )
            .unwrap();
        lock(&core, d.path(), &bound).unwrap();
        assert!(d.path().join(LOCK_FILE).is_file());
        let wrong = core
            .issue_token_bound("lock-normalisers", &target, "0000")
            .unwrap();
        assert!(lock(&core, d.path(), &wrong).is_err());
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
