//! Portable, user-space security primitives used by the Tshell agent.
//!
//! This crate deliberately makes no kernel-blocking or complete-protection claim.
//! It provides bounded static scanning and reversible quarantine as defense layers.

pub mod quarantine;
pub mod rules;
pub mod scanner;

pub use quarantine::{
    DEFAULT_LIST_LIMIT, QuarantineEntry, QuarantineError, QuarantineListing, QuarantineManager,
    QuarantineState, RestoreOptions,
};
pub use rules::{CompiledRuleSet, MatchMode, Pattern, Rule, RuleError, RuleSet};
pub use scanner::{
    EICAR_TEST_FILE, FileScanner, ScanBatch, ScanCancellation, ScanLimitError, ScanLimits,
    ScanResult, ScanSignal, Severity, SkipReason, Verdict,
};
