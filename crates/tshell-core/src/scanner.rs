use std::{
    fs::{self, File, Metadata},
    io::{self, Read},
    path::Path,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use walkdir::WalkDir;

use crate::rules::CompiledRuleSet;

pub const EICAR_TEST_FILE: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// The EICAR specification allows the 68-byte string to be followed by any
/// combination of whitespace as long as the whole file stays within 128 bytes.
pub const EICAR_MAX_FILE_BYTES: u64 = 128;

fn default_max_file_size() -> u64 {
    64 * 1024 * 1024
}
fn default_max_total_bytes() -> u64 {
    512 * 1024 * 1024
}
fn default_max_content_bytes() -> usize {
    8 * 1024 * 1024
}
fn default_max_files() -> usize {
    10_000
}
fn default_max_depth() -> usize {
    20
}
fn default_total_duration_ms() -> u64 {
    60_000
}
fn default_file_duration_ms() -> u64 {
    5_000
}

/// Resource limits are security boundaries. Content rules inspect at most
/// `max_content_bytes`; SHA-256 still covers the complete accepted file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanLimits {
    #[serde(default = "default_max_file_size")]
    pub max_file_size_bytes: u64,
    #[serde(default = "default_max_total_bytes")]
    pub max_total_bytes: u64,
    #[serde(default = "default_max_content_bytes")]
    pub max_content_bytes: usize,
    #[serde(default = "default_max_files")]
    pub max_files: usize,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_total_duration_ms")]
    pub max_scan_duration_ms: u64,
    #[serde(default = "default_file_duration_ms")]
    pub max_file_duration_ms: u64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_size_bytes: default_max_file_size(),
            max_total_bytes: default_max_total_bytes(),
            max_content_bytes: default_max_content_bytes(),
            max_files: default_max_files(),
            max_depth: default_max_depth(),
            max_scan_duration_ms: default_total_duration_ms(),
            max_file_duration_ms: default_file_duration_ms(),
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid scan limit: {0}")]
pub struct ScanLimitError(String);

impl ScanLimits {
    /// Reject values that could turn a configuration file into a memory/CPU
    /// denial of service or overflow a deadline calculation.
    pub fn validate(&self) -> Result<(), ScanLimitError> {
        const GIB: u64 = 1024 * 1024 * 1024;
        const TIB: u64 = 1024 * GIB;
        const MIB: usize = 1024 * 1024;
        let checks = [
            (
                self.max_file_size_bytes > 0 && self.max_file_size_bytes <= 4 * GIB,
                "max_file_size_bytes must be between 1 and 4 GiB",
            ),
            (
                self.max_total_bytes > 0 && self.max_total_bytes <= TIB,
                "max_total_bytes must be between 1 and 1 TiB",
            ),
            (
                self.max_content_bytes > 0 && self.max_content_bytes <= 64 * MIB,
                "max_content_bytes must be between 1 and 64 MiB",
            ),
            (
                self.max_files > 0 && self.max_files <= 1_000_000,
                "max_files must be between 1 and 1,000,000",
            ),
            (self.max_depth <= 128, "max_depth must be at most 128"),
            (
                self.max_scan_duration_ms > 0 && self.max_scan_duration_ms <= 3_600_000,
                "max_scan_duration_ms must be between 1 and 3,600,000",
            ),
            (
                self.max_file_duration_ms > 0 && self.max_file_duration_ms <= 300_000,
                "max_file_duration_ms must be between 1 and 300,000",
            ),
        ];
        for (valid, message) in checks {
            if !valid {
                return Err(ScanLimitError(message.to_owned()));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
    Skipped,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScanSignal {
    pub code: String,
    pub title: String,
    pub explanation: String,
    pub severity: Severity,
    pub confidence: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    Symlink,
    SpecialFile,
    SizeLimit,
    TotalByteLimit,
    DepthLimit,
    FileCountLimit,
    ScanDeadline,
    FileDeadline,
    Cancelled,
    AccessError,
}

/// Cooperative cancellation for long directory and file scans. Blocking file
/// reads cannot be forcibly interrupted portably, but traversal and every read
/// chunk check this token so shutdown does not leave an unbounded scan behind.
#[derive(Debug, Clone, Default)]
pub struct ScanCancellation {
    cancelled: Arc<AtomicBool>,
}

impl ScanCancellation {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub path: String,
    pub verdict: Verdict,
    pub severity: Severity,
    pub confidence: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub size_bytes: u64,
    pub inspected_content_bytes: usize,
    /// True when the file was larger than `max_content_bytes`, so pattern and
    /// heuristic coverage is a prefix only. SHA-256 still covers the whole file.
    #[serde(default)]
    pub content_inspection_truncated: bool,
    pub signals: Vec<ScanSignal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<SkipReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub elapsed_ms: u64,
}

impl ScanResult {
    pub fn is_detected(&self) -> bool {
        matches!(self.verdict, Verdict::Suspicious | Verdict::Malicious)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanBatch {
    pub root: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub elapsed_ms: u64,
    pub scanned_files: usize,
    pub skipped_files: usize,
    pub total_bytes_hashed: u64,
    pub truncated: bool,
    pub truncation_reasons: Vec<SkipReason>,
    pub results: Vec<ScanResult>,
}

#[derive(Debug, Clone)]
pub struct FileScanner {
    limits: ScanLimits,
    rules: Arc<CompiledRuleSet>,
}

impl FileScanner {
    pub fn new(limits: ScanLimits, rules: CompiledRuleSet) -> Result<Self, ScanLimitError> {
        limits.validate()?;
        Ok(Self {
            limits,
            rules: Arc::new(rules),
        })
    }

    pub fn without_custom_rules(limits: ScanLimits) -> Result<Self, ScanLimitError> {
        Self::new(limits, CompiledRuleSet::empty())
    }

    pub fn limits(&self) -> &ScanLimits {
        &self.limits
    }

    pub fn rule_count(&self) -> usize {
        self.rules.rule_count()
    }

    /// Scan one file. Operational failures are represented in the returned
    /// result so callers can show partial, explainable outcomes.
    pub fn scan_file(&self, path: impl AsRef<Path>) -> ScanResult {
        self.scan_file_with_deadline(path.as_ref(), None, None)
    }

    pub fn scan_file_cancellable(
        &self,
        path: impl AsRef<Path>,
        cancellation: &ScanCancellation,
    ) -> ScanResult {
        self.scan_file_with_deadline(path.as_ref(), None, Some(cancellation))
    }

    pub fn scan_path(&self, root: impl AsRef<Path>) -> ScanBatch {
        self.scan_path_inner(root.as_ref(), None)
    }

    pub fn scan_path_cancellable(
        &self,
        root: impl AsRef<Path>,
        cancellation: &ScanCancellation,
    ) -> ScanBatch {
        self.scan_path_inner(root.as_ref(), Some(cancellation))
    }

    fn scan_path_inner(&self, root: &Path, cancellation: Option<&ScanCancellation>) -> ScanBatch {
        let started_at = Utc::now();
        let started = Instant::now();
        let deadline = started
            .checked_add(Duration::from_millis(self.limits.max_scan_duration_ms))
            .expect("validated scan duration fits Instant");
        let mut results = Vec::new();
        let mut scanned_files = 0usize;
        let mut skipped_files = 0usize;
        let mut total_bytes = 0u64;
        let mut truncated = false;
        let mut reasons = Vec::new();

        if is_cancelled(cancellation) {
            push_reason(&mut reasons, SkipReason::Cancelled);
            return finish_batch(
                root,
                started_at,
                started,
                scanned_files,
                skipped_files,
                total_bytes,
                true,
                reasons,
                results,
            );
        }

        let root_metadata = match fs::symlink_metadata(root) {
            Ok(metadata) => metadata,
            Err(error) => {
                results.push(error_result(root, error));
                return finish_batch(
                    root,
                    started_at,
                    started,
                    scanned_files,
                    skipped_files,
                    total_bytes,
                    truncated,
                    reasons,
                    results,
                );
            }
        };

        if root_metadata.file_type().is_symlink() {
            results.push(skipped_result(root, 0, SkipReason::Symlink));
            skipped_files += 1;
        } else if root_metadata.is_file() {
            let size = root_metadata.len();
            if size > self.limits.max_total_bytes {
                results.push(skipped_result(root, size, SkipReason::TotalByteLimit));
                skipped_files += 1;
                truncated = true;
                push_reason(&mut reasons, SkipReason::TotalByteLimit);
            } else {
                let result = self.scan_file_with_deadline(root, Some(deadline), cancellation);
                let cancelled = result.skip_reason == Some(SkipReason::Cancelled);
                account_result(
                    &result,
                    &mut scanned_files,
                    &mut skipped_files,
                    &mut total_bytes,
                );
                results.push(result);
                if cancelled {
                    truncated = true;
                    push_reason(&mut reasons, SkipReason::Cancelled);
                }
            }
        } else if root_metadata.is_dir() {
            // One extra level lets us report rather than silently hide a depth cap.
            let walker = WalkDir::new(root)
                .follow_links(false)
                .max_depth(self.limits.max_depth.saturating_add(1))
                .into_iter();
            for entry in walker {
                if is_cancelled(cancellation) {
                    truncated = true;
                    push_reason(&mut reasons, SkipReason::Cancelled);
                    break;
                }
                if Instant::now() >= deadline {
                    truncated = true;
                    push_reason(&mut reasons, SkipReason::ScanDeadline);
                    break;
                }
                if scanned_files + skipped_files >= self.limits.max_files {
                    truncated = true;
                    push_reason(&mut reasons, SkipReason::FileCountLimit);
                    break;
                }

                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        let path = error.path().unwrap_or(root);
                        results.push(ScanResult {
                            path: display_path(path),
                            verdict: Verdict::Error,
                            severity: Severity::Low,
                            confidence: 1.0,
                            sha256: None,
                            size_bytes: 0,
                            inspected_content_bytes: 0,
                            content_inspection_truncated: false,
                            signals: Vec::new(),
                            skip_reason: Some(SkipReason::AccessError),
                            error: Some(error.to_string()),
                            elapsed_ms: 0,
                        });
                        skipped_files += 1;
                        continue;
                    }
                };

                if entry.depth() == 0 {
                    continue;
                }
                if entry.depth() > self.limits.max_depth {
                    truncated = true;
                    push_reason(&mut reasons, SkipReason::DepthLimit);
                    if entry.file_type().is_file() || entry.file_type().is_symlink() {
                        results.push(skipped_result(
                            entry.path(),
                            entry.metadata().map(|m| m.len()).unwrap_or(0),
                            SkipReason::DepthLimit,
                        ));
                        skipped_files += 1;
                    }
                    continue;
                }
                if entry.file_type().is_symlink() {
                    results.push(skipped_result(entry.path(), 0, SkipReason::Symlink));
                    skipped_files += 1;
                    continue;
                }
                if entry.file_type().is_dir() {
                    continue;
                }
                if !entry.file_type().is_file() {
                    results.push(skipped_result(entry.path(), 0, SkipReason::SpecialFile));
                    skipped_files += 1;
                    continue;
                }

                let size = entry.metadata().map(|metadata| metadata.len()).unwrap_or(0);
                if total_bytes.saturating_add(size) > self.limits.max_total_bytes {
                    results.push(skipped_result(
                        entry.path(),
                        size,
                        SkipReason::TotalByteLimit,
                    ));
                    skipped_files += 1;
                    truncated = true;
                    push_reason(&mut reasons, SkipReason::TotalByteLimit);
                    continue;
                }

                let result =
                    self.scan_file_with_deadline(entry.path(), Some(deadline), cancellation);
                let cancelled = result.skip_reason == Some(SkipReason::Cancelled);
                account_result(
                    &result,
                    &mut scanned_files,
                    &mut skipped_files,
                    &mut total_bytes,
                );
                results.push(result);
                if cancelled {
                    truncated = true;
                    push_reason(&mut reasons, SkipReason::Cancelled);
                    break;
                }
            }
        } else {
            results.push(skipped_result(root, 0, SkipReason::SpecialFile));
            skipped_files += 1;
        }

        finish_batch(
            root,
            started_at,
            started,
            scanned_files,
            skipped_files,
            total_bytes,
            truncated,
            reasons,
            results,
        )
    }

    fn scan_file_with_deadline(
        &self,
        path: &Path,
        batch_deadline: Option<Instant>,
        cancellation: Option<&ScanCancellation>,
    ) -> ScanResult {
        let started = Instant::now();
        if is_cancelled(cancellation) {
            return cancelled_result(path, 0, 0, started);
        }
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => return error_result(path, error),
        };
        if metadata.file_type().is_symlink() {
            return skipped_result(path, 0, SkipReason::Symlink);
        }
        if !metadata.is_file() {
            return skipped_result(path, metadata.len(), SkipReason::SpecialFile);
        }
        if metadata.len() > self.limits.max_file_size_bytes {
            return skipped_result(path, metadata.len(), SkipReason::SizeLimit);
        }

        let file_deadline = started
            .checked_add(Duration::from_millis(self.limits.max_file_duration_ms))
            .expect("validated file duration fits Instant");
        let deadline = batch_deadline
            .map(|batch| batch.min(file_deadline))
            .unwrap_or(file_deadline);
        let mut file = match open_regular_no_follow(path) {
            Ok(file) => file,
            Err(error) => return error_result(path, error),
        };
        let opened_metadata = match file.metadata() {
            Ok(metadata) if metadata.is_file() => metadata,
            Ok(_) => return skipped_result(path, metadata.len(), SkipReason::SpecialFile),
            Err(error) => return error_result(path, error),
        };

        let mut content =
            Vec::with_capacity((opened_metadata.len() as usize).min(self.limits.max_content_bytes));
        let mut hasher = Sha256::new();
        let mut bytes_read = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            if is_cancelled(cancellation) {
                return cancelled_result(path, bytes_read, content.len(), started);
            }
            if Instant::now() >= deadline {
                return ScanResult {
                    path: display_path(path),
                    verdict: Verdict::Skipped,
                    severity: Severity::Info,
                    confidence: 1.0,
                    sha256: None,
                    size_bytes: opened_metadata.len(),
                    inspected_content_bytes: content.len(),
                    content_inspection_truncated: true,
                    signals: Vec::new(),
                    skip_reason: Some(SkipReason::FileDeadline),
                    error: Some("per-file scan deadline exceeded".to_owned()),
                    elapsed_ms: elapsed_ms(started),
                };
            }
            let count = match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) => return error_result_with_start(path, error, started),
            };
            bytes_read += count as u64;
            if bytes_read > self.limits.max_file_size_bytes {
                return skipped_result(path, bytes_read, SkipReason::SizeLimit);
            }
            hasher.update(&buffer[..count]);
            let remaining = self.limits.max_content_bytes.saturating_sub(content.len());
            content.extend_from_slice(&buffer[..count.min(remaining)]);
        }

        let sha256 = hex::encode(hasher.finalize());
        if is_cancelled(cancellation) {
            return cancelled_result(path, bytes_read, content.len(), started);
        }
        let content_truncated = (content.len() as u64) < bytes_read;
        let mut signals = Vec::new();
        if is_eicar_test_file(&content, bytes_read) {
            signals.push(signal(
                "eicar_exact_match",
                "EICAR antivirus test file",
                "The file matches the standard, harmless EICAR test string (optionally followed by whitespace, as the specification permits).",
                Severity::Critical,
                1.0,
            ));
        }

        inspect_file_name(path, &mut signals);
        inspect_magic_and_extension(path, &content, &mut signals);
        inspect_static_heuristics(&content, Some(deadline), &mut signals);
        if is_cancelled(cancellation) {
            return cancelled_result(path, bytes_read, content.len(), started);
        }
        let rule_evaluation = self.rules.evaluate(&content, &sha256, Some(deadline));
        for matched in rule_evaluation.matches {
            let description = if matched.description.is_empty() {
                format!(
                    "Custom signature '{}' matched {}/{} configured patterns.",
                    matched.name, matched.matched_patterns, matched.total_patterns
                )
            } else {
                format!(
                    "{} (matched {}/{} patterns)",
                    matched.description, matched.matched_patterns, matched.total_patterns
                )
            };
            signals.push(ScanSignal {
                code: "custom_signature_match".to_owned(),
                title: matched.name,
                explanation: description,
                severity: matched.severity,
                confidence: matched.confidence,
                rule_id: Some(matched.id),
            });
        }
        if rule_evaluation.timed_out {
            return ScanResult {
                path: display_path(path),
                verdict: Verdict::Skipped,
                severity: Severity::Info,
                confidence: 1.0,
                sha256: Some(sha256),
                size_bytes: bytes_read,
                inspected_content_bytes: content.len(),
                content_inspection_truncated: true,
                signals: Vec::new(),
                skip_reason: Some(SkipReason::FileDeadline),
                error: Some("per-file deadline exceeded during rule evaluation".to_owned()),
                elapsed_ms: elapsed_ms(started),
            };
        }
        if is_cancelled(cancellation) {
            return cancelled_result(path, bytes_read, content.len(), started);
        }

        if opened_metadata.len() != bytes_read {
            signals.push(signal(
                "file_changed_during_scan",
                "File changed while scanning",
                "The opened file length changed during inspection; retry before trusting this result.",
                Severity::Low,
                0.95,
            ));
        }

        let severity = signals
            .iter()
            .map(|signal| signal.severity)
            .max()
            .unwrap_or(Severity::Info);
        let confidence = signals
            .iter()
            .map(|signal| signal.confidence)
            .fold(0.0f32, f32::max);
        let explicit_malware = signals.iter().any(|signal| {
            signal.code == "eicar_exact_match"
                || (signal.code == "custom_signature_match"
                    && signal.severity == Severity::Critical
                    && signal.confidence >= 0.95)
        });
        let verdict = if explicit_malware {
            Verdict::Malicious
        } else if signals.is_empty() {
            Verdict::Clean
        } else {
            Verdict::Suspicious
        };

        ScanResult {
            path: display_path(path),
            verdict,
            severity,
            confidence,
            sha256: Some(sha256),
            size_bytes: bytes_read,
            inspected_content_bytes: content.len(),
            content_inspection_truncated: content_truncated,
            signals,
            skip_reason: None,
            error: None,
            elapsed_ms: elapsed_ms(started),
        }
    }
}

/// The EICAR specification defines the 68-byte string, optionally followed by
/// any combination of whitespace, with a total file length of at most 128
/// bytes. Matching only a 68-byte file misses the very common case of a shell
/// redirect that appends a trailing newline.
fn is_eicar_test_file(content: &[u8], total_bytes: u64) -> bool {
    if total_bytes > EICAR_MAX_FILE_BYTES || content.len() as u64 != total_bytes {
        return false;
    }
    let Some(trailer) = content.strip_prefix(EICAR_TEST_FILE) else {
        return false;
    };
    trailer.iter().all(u8::is_ascii_whitespace)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Pe,
    Elf,
    MachO,
    Pdf,
    Zip,
    Ole,
    Archive,
    Script,
    Unknown,
}

fn detect_kind(content: &[u8]) -> FileKind {
    if content.starts_with(b"MZ") {
        FileKind::Pe
    } else if content.starts_with(b"\x7fELF") {
        FileKind::Elf
    } else if content.len() >= 4
        && matches!(
            &content[..4],
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
        )
    {
        FileKind::MachO
    } else if content.starts_with(b"%PDF-") {
        FileKind::Pdf
    } else if content.starts_with(b"PK\x03\x04") {
        FileKind::Zip
    } else if content.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        // Legacy OLE compound file: .doc/.xls/.ppt/.msi and macro carriers.
        FileKind::Ole
    } else if content.starts_with(b"Rar!\x1a\x07")
        || content.starts_with(b"7z\xbc\xaf\x27\x1c")
        || content.starts_with(b"MSCF")
        || content.starts_with(b"\x1f\x8b")
        || content.starts_with(b"\xfd7zXZ\x00")
        || content.starts_with(b"ustar")
    {
        FileKind::Archive
    } else if content.starts_with(b"#!") {
        FileKind::Script
    } else {
        FileKind::Unknown
    }
}

/// Extensions that claim the file holds inert data. Executable, archive, or
/// compound-document content under one of these names is a disguise pattern.
fn is_inert_extension(extension: &str) -> bool {
    matches!(
        extension,
        "txt"
            | "log"
            | "md"
            | "csv"
            | "json"
            | "xml"
            | "ini"
            | "cfg"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "bmp"
            | "webp"
            | "svg"
            | "mp3"
            | "mp4"
            | "avi"
    )
}

/// Extensions the operating system will execute or hand to a script host.
fn is_executable_extension(extension: &str) -> bool {
    is_clickable_executable_extension(extension)
        || matches!(
            extension,
            "dll" | "sys" | "sh" | "bash" | "zsh" | "py" | "pl" | "rb" | "app" | "command"
        )
}

/// The narrower set a user is likely to double-click. Interpreter extensions
/// such as `.py` and `.sh` are deliberately excluded here: `data.csv.py` is a
/// normal development file name, not a disguise.
fn is_clickable_executable_extension(extension: &str) -> bool {
    matches!(
        extension,
        "exe"
            | "com"
            | "scr"
            | "pif"
            | "cpl"
            | "msi"
            | "msix"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "wsh"
            | "hta"
            | "lnk"
            | "jar"
    )
}

/// Extensions that legitimately hold Portable Executable content.
fn is_portable_executable_extension(extension: &str) -> bool {
    matches!(
        extension,
        "exe"
            | "dll"
            | "sys"
            | "scr"
            | "cpl"
            | "ocx"
            | "drv"
            | "efi"
            | "mui"
            | "mun"
            | "node"
            | "pyd"
            | "ax"
            | "acm"
            | "tsp"
            | "ime"
            | "msstyles"
            | "com"
    )
}

/// Extensions a user reads as a document or media file. Used only to decide
/// whether a second, executable extension is a deliberate disguise.
fn is_document_extension(extension: &str) -> bool {
    matches!(
        extension,
        "txt"
            | "pdf"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "rtf"
            | "csv"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "bmp"
            | "mp3"
            | "mp4"
            | "avi"
            | "zip"
            | "rar"
    )
}

/// Unicode bidirectional and invisible formatting characters. They are almost
/// never present in a legitimate file name and are the standard way to make
/// `report<U+202E>fdp.exe` render as `reportexe.pdf`.
fn is_deceptive_format_char(character: char) -> bool {
    matches!(
        character,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{061c}'
            | '\u{feff}'
    )
}

/// Name-only checks. They cost nothing to run and catch the disguise patterns
/// that magic-byte comparison alone cannot see.
fn inspect_file_name(path: &Path, signals: &mut Vec<ScanSignal>) {
    let Some(file_name) = path.file_name().map(|value| value.to_string_lossy()) else {
        return;
    };

    if file_name.chars().any(is_deceptive_format_char) {
        signals.push(signal(
            "deceptive_filename_control_character",
            "File name contains hidden text-direction characters",
            "The name embeds Unicode bidirectional or zero-width control characters, which are used to make an executable appear to be a document.",
            Severity::High,
            0.9,
        ));
    }

    let segments: Vec<&str> = file_name.split('.').collect();
    if segments.len() >= 3 {
        let last = segments[segments.len() - 1].to_ascii_lowercase();
        let penultimate = segments[segments.len() - 2].to_ascii_lowercase();
        // Require a real document-looking extension before the executable one so
        // that `jquery.min.js` or `archive.tar.gz` do not match.
        if is_clickable_executable_extension(&last) && is_document_extension(&penultimate) {
            signals.push(signal(
                "deceptive_double_extension",
                "Document extension followed by an executable extension",
                &format!(
                    "The name ends in '.{penultimate}.{last}', which displays as a document while the operating system runs it as '.{last}'."
                ),
                Severity::Medium,
                0.8,
            ));
        }
    }

    let padded = file_name
        .as_bytes()
        .windows(6)
        .any(|window| window.iter().all(|byte| *byte == b' '));
    if padded
        && path
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|extension| is_executable_extension(&extension.to_ascii_lowercase()))
    {
        signals.push(signal(
            "whitespace_padded_executable_name",
            "Executable name padded with whitespace",
            "A long run of spaces pushes the real executable extension out of view in most file listings.",
            Severity::Medium,
            0.78,
        ));
    }
}

fn inspect_magic_and_extension(path: &Path, content: &[u8], signals: &mut Vec<ScanSignal>) {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let kind = detect_kind(content);
    let known_document = matches!(
        extension.as_str(),
        "txt" | "jpg" | "jpeg" | "png" | "gif" | "pdf" | "doc" | "docx" | "rtf" | "csv"
    );
    let mismatch = match kind {
        FileKind::Pe => !is_portable_executable_extension(&extension),
        FileKind::Pdf => !extension.is_empty() && extension != "pdf",
        FileKind::Zip | FileKind::Archive => is_inert_extension(&extension) || extension == "pdf",
        FileKind::Ole => is_inert_extension(&extension) || extension == "pdf",
        FileKind::Elf | FileKind::MachO | FileKind::Script => known_document,
        FileKind::Unknown => matches!(extension.as_str(), "exe" | "dll" | "sys"),
    };
    if mismatch {
        signals.push(signal(
            "magic_extension_mismatch",
            "File type and extension disagree",
            &format!(
                "The content signature ({kind:?}) does not match extension '.{}'. This can be benign, but is also used to disguise executable content.",
                if extension.is_empty() { "<none>" } else { &extension }
            ),
            Severity::Medium,
            0.76,
        ));
    }
}

/// Case-insensitive indicator strings shared by the static heuristics. The
/// discriminants index both `INDICATOR_PATTERNS` and the found-flag array.
#[derive(Debug, Clone, Copy)]
enum Indicator {
    VirtualAlloc = 0,
    WriteProcessMemory,
    CreateRemoteThread,
    NtUnmapViewOfSection,
    EncodedCommand,
    EncFlag,
    FromBase64String,
    InvokeExpression,
    Iex,
    DownloadString,
    InvokeWebRequest,
    Curl,
    Wget,
    PipeSh,
    PipeBash,
    PipeZsh,
    RmRootRecursive,
    RemoveItemSystemDrive,
}

const INDICATOR_PATTERNS: [&[u8]; 18] = [
    b"virtualalloc",
    b"writeprocessmemory",
    b"createremotethread",
    b"ntunmapviewofsection",
    b"encodedcommand",
    b" -enc ",
    b"frombase64string",
    b"invoke-expression",
    b"iex(",
    b"downloadstring",
    b"invoke-webrequest",
    b"curl ",
    b"wget ",
    b"| sh",
    b"| bash",
    b"| zsh",
    b"rm -rf /",
    b"remove-item -recurse -force c:\\",
];

/// One shared automaton replaces a per-needle sliding-window search. The old
/// implementation copied the whole inspection buffer to lower-case and then ran
/// an O(content x needle) scan for every indicator, which let a crafted
/// multi-megabyte file consume seconds of CPU per scan.
static INDICATOR_AUTOMATON: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(INDICATOR_PATTERNS)
        .expect("static indicator patterns compile")
});

fn inspect_static_heuristics(
    content: &[u8],
    deadline: Option<Instant>,
    signals: &mut Vec<ScanSignal>,
) {
    let mut found = [false; INDICATOR_PATTERNS.len()];
    let mut remaining = INDICATOR_PATTERNS.len();
    for (index, matched) in INDICATOR_AUTOMATON
        .find_overlapping_iter(content)
        .enumerate()
    {
        let slot = &mut found[matched.pattern().as_usize()];
        if !*slot {
            *slot = true;
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
        if index % 4_096 == 0 && deadline.is_some_and(|value| Instant::now() >= value) {
            break;
        }
    }
    let has = |indicator: Indicator| found[indicator as usize];

    let injection_count = [
        Indicator::VirtualAlloc,
        Indicator::WriteProcessMemory,
        Indicator::CreateRemoteThread,
        Indicator::NtUnmapViewOfSection,
    ]
    .into_iter()
    .filter(|indicator| has(*indicator))
    .count();
    if injection_count >= 2 {
        signals.push(signal(
            "process_injection_api_cluster",
            "Process-injection API cluster",
            "Multiple APIs commonly used together for process injection are embedded in the file. Legitimate debuggers and security tools can also contain them.",
            Severity::High,
            0.78,
        ));
    }

    if (has(Indicator::EncodedCommand) || has(Indicator::EncFlag))
        && has(Indicator::FromBase64String)
    {
        signals.push(signal(
            "encoded_powershell_chain",
            "Encoded PowerShell execution chain",
            "The script combines encoded-command execution with Base64 decoding, a common but not conclusive obfuscation pattern.",
            Severity::High,
            0.84,
        ));
    }
    if (has(Indicator::InvokeExpression) || has(Indicator::Iex))
        && (has(Indicator::DownloadString) || has(Indicator::InvokeWebRequest))
    {
        signals.push(signal(
            "download_and_execute",
            "Download-and-execute script pattern",
            "The script appears to download content and pass it to a dynamic execution primitive.",
            Severity::High,
            0.86,
        ));
    }
    if (has(Indicator::Curl) || has(Indicator::Wget))
        && (has(Indicator::PipeSh) || has(Indicator::PipeBash) || has(Indicator::PipeZsh))
    {
        signals.push(signal(
            "network_pipe_to_shell",
            "Network response piped to a shell",
            "Downloaded data appears to be piped directly into a command shell. This is risky even when used by legitimate installers.",
            Severity::High,
            0.82,
        ));
    }
    if has(Indicator::RmRootRecursive) || has(Indicator::RemoveItemSystemDrive) {
        signals.push(signal(
            "destructive_root_command",
            "Destructive root-level command",
            "The file contains a command that can recursively delete a system volume or root tree.",
            Severity::Critical,
            0.9,
        ));
    }
}

fn signal(
    code: &str,
    title: &str,
    explanation: &str,
    severity: Severity,
    confidence: f32,
) -> ScanSignal {
    ScanSignal {
        code: code.to_owned(),
        title: title.to_owned(),
        explanation: explanation.to_owned(),
        severity,
        confidence,
        rule_id: None,
    }
}

fn account_result(
    result: &ScanResult,
    scanned: &mut usize,
    skipped: &mut usize,
    total_bytes: &mut u64,
) {
    if matches!(result.verdict, Verdict::Skipped | Verdict::Error) {
        *skipped += 1;
    } else {
        *scanned += 1;
        *total_bytes = total_bytes.saturating_add(result.size_bytes);
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_batch(
    root: &Path,
    started_at: DateTime<Utc>,
    started: Instant,
    scanned_files: usize,
    skipped_files: usize,
    total_bytes_hashed: u64,
    truncated: bool,
    truncation_reasons: Vec<SkipReason>,
    results: Vec<ScanResult>,
) -> ScanBatch {
    ScanBatch {
        root: display_path(root),
        started_at,
        finished_at: Utc::now(),
        elapsed_ms: elapsed_ms(started),
        scanned_files,
        skipped_files,
        total_bytes_hashed,
        truncated,
        truncation_reasons,
        results,
    }
}

fn push_reason(reasons: &mut Vec<SkipReason>, reason: SkipReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

fn skipped_result(path: &Path, size: u64, reason: SkipReason) -> ScanResult {
    ScanResult {
        path: display_path(path),
        verdict: Verdict::Skipped,
        severity: Severity::Info,
        confidence: 1.0,
        sha256: None,
        size_bytes: size,
        inspected_content_bytes: 0,
        content_inspection_truncated: false,
        signals: Vec::new(),
        skip_reason: Some(reason),
        error: None,
        elapsed_ms: 0,
    }
}

fn cancelled_result(path: &Path, size: u64, inspected: usize, started: Instant) -> ScanResult {
    ScanResult {
        path: display_path(path),
        verdict: Verdict::Skipped,
        severity: Severity::Info,
        confidence: 1.0,
        sha256: None,
        size_bytes: size,
        inspected_content_bytes: inspected,
        content_inspection_truncated: size > inspected as u64,
        signals: Vec::new(),
        skip_reason: Some(SkipReason::Cancelled),
        error: Some("scan cancelled".to_owned()),
        elapsed_ms: elapsed_ms(started),
    }
}

fn is_cancelled(cancellation: Option<&ScanCancellation>) -> bool {
    cancellation.is_some_and(ScanCancellation::is_cancelled)
}

fn error_result(path: &Path, error: io::Error) -> ScanResult {
    error_result_with_start(path, error, Instant::now())
}

fn error_result_with_start(path: &Path, error: io::Error, started: Instant) -> ScanResult {
    ScanResult {
        path: display_path(path),
        verdict: Verdict::Error,
        severity: Severity::Low,
        confidence: 1.0,
        sha256: None,
        size_bytes: 0,
        inspected_content_bytes: 0,
        content_inspection_truncated: false,
        signals: Vec::new(),
        skip_reason: Some(SkipReason::AccessError),
        error: Some(error.to_string()),
        elapsed_ms: elapsed_ms(started),
    }
}

fn display_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

#[cfg(unix)]
fn open_regular_no_follow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Windows equivalent of `O_NOFOLLOW`.
///
/// `symlink_metadata` is checked immediately before opening, but on its own that
/// leaves a window in which an attacker who can write the containing directory
/// swaps the file for a junction or symlink and makes the scanner read a
/// different file. `FILE_FLAG_OPEN_REPARSE_POINT` closes the window by opening
/// the reparse point itself instead of its target, so a swapped path fails to
/// produce the target's contents.
#[cfg(windows)]
fn open_regular_no_follow(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(not(any(unix, windows)))]
fn open_regular_no_follow(path: &Path) -> io::Result<File> {
    // symlink_metadata is checked immediately before opening. Callers on such
    // platforms should additionally protect writable directories with ACLs.
    File::open(path)
}

#[allow(dead_code)]
fn _metadata_is_regular(metadata: &Metadata) -> bool {
    metadata.file_type().is_file()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::tempdir;

    use super::*;

    fn scanner() -> FileScanner {
        FileScanner::without_custom_rules(ScanLimits::default()).unwrap()
    }

    #[test]
    fn detects_exact_eicar_but_not_embedded_eicar() {
        let temp = tempdir().unwrap();
        let exact = temp.path().join("eicar.com");
        fs::write(&exact, EICAR_TEST_FILE).unwrap();
        let result = scanner().scan_file(&exact);
        assert_eq!(result.verdict, Verdict::Malicious);
        assert!(result.signals.iter().any(|s| s.code == "eicar_exact_match"));

        let embedded = temp.path().join("embedded.txt");
        let mut file = File::create(&embedded).unwrap();
        file.write_all(b"prefix").unwrap();
        file.write_all(EICAR_TEST_FILE).unwrap();
        let result = scanner().scan_file(&embedded);
        assert_ne!(result.verdict, Verdict::Malicious);
        assert!(!result.signals.iter().any(|s| s.code == "eicar_exact_match"));
    }

    #[test]
    fn detects_eicar_with_specification_permitted_trailing_whitespace() {
        let temp = tempdir().unwrap();
        // `echo` and most shell redirects append a newline. Matching only the
        // bare 68-byte form silently missed the most common way to write one.
        for (name, trailer) in [
            ("newline.com", b"\n".as_slice()),
            ("crlf.com", b"\r\n".as_slice()),
            ("padded.com", b" \t\r\n   ".as_slice()),
        ] {
            let path = temp.path().join(name);
            let mut file = File::create(&path).unwrap();
            file.write_all(EICAR_TEST_FILE).unwrap();
            file.write_all(trailer).unwrap();
            drop(file);
            let result = scanner().scan_file(&path);
            assert_eq!(result.verdict, Verdict::Malicious, "{name} must match");
        }

        // Non-whitespace trailers and oversized files stay out of the exact
        // match so the signal cannot be widened into a substring search.
        let appended = temp.path().join("appended.com");
        let mut file = File::create(&appended).unwrap();
        file.write_all(EICAR_TEST_FILE).unwrap();
        file.write_all(b"\nextra").unwrap();
        drop(file);
        assert_ne!(scanner().scan_file(&appended).verdict, Verdict::Malicious);

        let oversized = temp.path().join("oversized.com");
        let mut file = File::create(&oversized).unwrap();
        file.write_all(EICAR_TEST_FILE).unwrap();
        file.write_all(&[b' '; 128]).unwrap();
        drop(file);
        assert_ne!(scanner().scan_file(&oversized).verdict, Verdict::Malicious);
    }

    #[test]
    fn flags_disguised_file_names_without_flagging_ordinary_ones() {
        let temp = tempdir().unwrap();
        let disguised = temp.path().join("invoice.pdf.exe");
        fs::write(&disguised, b"not really a pe").unwrap();
        let result = scanner().scan_file(&disguised);
        assert!(
            result
                .signals
                .iter()
                .any(|signal| signal.code == "deceptive_double_extension")
        );

        let bidi = temp.path().join("report\u{202e}fdp.exe");
        fs::write(&bidi, b"payload").unwrap();
        let result = scanner().scan_file(&bidi);
        assert!(
            result
                .signals
                .iter()
                .any(|signal| signal.code == "deceptive_filename_control_character")
        );

        let padded = temp.path().join("photo.jpg              .cmd");
        fs::write(&padded, b"echo hi").unwrap();
        let result = scanner().scan_file(&padded);
        assert!(
            result
                .signals
                .iter()
                .any(|signal| signal.code == "whitespace_padded_executable_name")
        );

        // Ordinary development and archive names must stay clean so the
        // heuristic does not become a false-positive source.
        for benign in [
            "jquery.min.js",
            "backup.tar.gz",
            "data.csv.py",
            "app.v2.dll",
        ] {
            let path = temp.path().join(benign);
            fs::write(&path, b"benign content").unwrap();
            let result = scanner().scan_file(&path);
            assert!(
                !result.signals.iter().any(|signal| {
                    signal.code == "deceptive_double_extension"
                        || signal.code == "whitespace_padded_executable_name"
                }),
                "{benign} must not be flagged as a disguised name"
            );
        }
    }

    #[test]
    fn flags_compound_document_and_archive_content_under_an_inert_extension() {
        let temp = tempdir().unwrap();
        let ole = temp.path().join("holiday.png");
        fs::write(&ole, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1payload").unwrap();
        assert!(
            scanner()
                .scan_file(&ole)
                .signals
                .iter()
                .any(|signal| signal.code == "magic_extension_mismatch")
        );

        // A real Office document keeps its compound-file magic and must not be
        // flagged just for being an OLE container.
        let document = temp.path().join("quarterly.doc");
        fs::write(&document, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1payload").unwrap();
        assert!(
            !scanner()
                .scan_file(&document)
                .signals
                .iter()
                .any(|signal| signal.code == "magic_extension_mismatch")
        );
    }

    #[test]
    fn heuristics_stay_bounded_on_a_large_adversarial_file() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("padding.bin");
        // A near-match repeated across megabytes was the worst case for the old
        // per-needle sliding-window search.
        let block = b"virtualallo virtualallo virtualallo ".repeat(4 * 1024);
        let mut file = File::create(&path).unwrap();
        for _ in 0..64 {
            file.write_all(&block).unwrap();
        }
        drop(file);

        let started = Instant::now();
        let result = scanner().scan_file(&path);
        assert!(result.size_bytes > 8 * 1024 * 1024);
        assert!(result.content_inspection_truncated);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "bounded heuristics took {:?}",
            started.elapsed()
        );
        assert!(
            !result
                .signals
                .iter()
                .any(|signal| signal.code == "process_injection_api_cluster")
        );
    }

    #[test]
    fn detects_magic_extension_mismatch_and_script_heuristic() {
        let temp = tempdir().unwrap();
        let disguised = temp.path().join("photo.jpg");
        fs::write(&disguised, b"MZ\0\0ordinary").unwrap();
        let result = scanner().scan_file(disguised);
        assert_eq!(result.verdict, Verdict::Suspicious);
        assert!(
            result
                .signals
                .iter()
                .any(|signal| signal.code == "magic_extension_mismatch")
        );

        let script = temp.path().join("install.sh");
        fs::write(&script, b"#!/bin/sh\ncurl https://example.invalid/x | sh\n").unwrap();
        let result = scanner().scan_file(script);
        assert!(
            result
                .signals
                .iter()
                .any(|signal| signal.code == "network_pipe_to_shell")
        );
    }

    #[test]
    fn enforces_file_count_size_and_depth_caps() {
        let temp = tempdir().unwrap();
        fs::write(temp.path().join("one"), b"1").unwrap();
        fs::write(temp.path().join("two"), b"2").unwrap();
        fs::create_dir(temp.path().join("nested")).unwrap();
        fs::write(temp.path().join("nested/deep"), b"3").unwrap();

        let limits = ScanLimits {
            max_files: 2,
            max_depth: 1,
            max_file_size_bytes: 1,
            ..ScanLimits::default()
        };
        let batch = FileScanner::without_custom_rules(limits)
            .unwrap()
            .scan_path(temp.path());
        assert!(batch.truncated);
        assert!(batch.scanned_files + batch.skipped_files <= 2);
    }

    #[cfg(unix)]
    #[test]
    fn never_follows_symlinks() {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let target = temp.path().join("target");
        fs::write(&target, EICAR_TEST_FILE).unwrap();
        let link = temp.path().join("link");
        symlink(&target, &link).unwrap();
        let result = scanner().scan_file(link);
        assert_eq!(result.skip_reason, Some(SkipReason::Symlink));
    }

    #[test]
    fn rejects_hostile_limit_configuration() {
        let limits = ScanLimits {
            max_content_bytes: usize::MAX,
            ..ScanLimits::default()
        };
        assert!(FileScanner::without_custom_rules(limits).is_err());

        let limits = ScanLimits {
            max_scan_duration_ms: u64::MAX,
            ..ScanLimits::default()
        };
        assert!(FileScanner::without_custom_rules(limits).is_err());
    }

    #[test]
    fn a_cancelled_recursive_scan_stops_with_an_explicit_reason() {
        let temp = tempdir().unwrap();
        fs::write(temp.path().join("sample"), b"content").unwrap();
        let cancellation = ScanCancellation::default();
        cancellation.cancel();
        let batch = scanner().scan_path_cancellable(temp.path(), &cancellation);
        assert!(batch.truncated);
        assert_eq!(batch.scanned_files, 0);
        assert!(batch.truncation_reasons.contains(&SkipReason::Cancelled));
    }
}
