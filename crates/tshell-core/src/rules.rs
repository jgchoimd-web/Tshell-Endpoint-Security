use std::{collections::HashSet, fs, path::Path, time::Instant};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::scanner::Severity;

const MAX_RULE_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RULES: usize = 512;
const MAX_PATTERNS: usize = 2_048;
const MAX_TOTAL_NEEDLE_BYTES: usize = 1024 * 1024;
const MAX_NEEDLE_BYTES: usize = 64 * 1024;

fn default_enabled() -> bool {
    true
}

fn default_confidence() -> f32 {
    0.8
}

/// A versioned collection of local static signatures.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSet {
    pub version: u32,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    #[serde(default = "default_confidence")]
    pub confidence: f32,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub match_mode: MatchMode,
    pub patterns: Vec<Pattern>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    #[default]
    Any,
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Pattern {
    Literal {
        value: String,
        #[serde(default)]
        case_insensitive: bool,
    },
    Hex {
        value: String,
    },
    Sha256 {
        value: String,
    },
}

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("cannot read rule file: {0}")]
    Io(#[from] std::io::Error),
    #[error("rule file exceeds {MAX_RULE_FILE_BYTES} bytes")]
    FileTooLarge,
    #[error("invalid rule JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported rule format version {0}")]
    UnsupportedVersion(u32),
    #[error("rule set contains more than {MAX_RULES} rules")]
    TooManyRules,
    #[error("duplicate or empty rule id: {0:?}")]
    InvalidRuleId(String),
    #[error("rule {rule_id}: {message}")]
    InvalidRule { rule_id: String, message: String },
}

#[derive(Debug, Clone)]
pub struct CompiledRuleSet {
    pub version: u32,
    rules: Vec<CompiledRule>,
    sensitive: Option<AhoCorasick>,
    insensitive: Option<AhoCorasick>,
    sensitive_count: usize,
    insensitive_count: usize,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    source: Rule,
    patterns: Vec<CompiledPattern>,
}

#[derive(Debug, Clone)]
enum CompiledPattern {
    Sensitive(usize),
    Insensitive(usize),
    Sha256(String),
}

#[derive(Debug, Clone)]
pub(crate) struct RuleMatch {
    pub id: String,
    pub name: String,
    pub description: String,
    pub severity: Severity,
    pub confidence: f32,
    pub matched_patterns: usize,
    pub total_patterns: usize,
}

pub(crate) struct RuleEvaluation {
    pub matches: Vec<RuleMatch>,
    pub timed_out: bool,
}

impl CompiledRuleSet {
    pub fn empty() -> Self {
        Self {
            version: 1,
            rules: Vec::new(),
            sensitive: None,
            insensitive: None,
            sensitive_count: 0,
            insensitive_count: 0,
        }
    }

    pub fn from_json_slice(input: &[u8]) -> Result<Self, RuleError> {
        if input.len() as u64 > MAX_RULE_FILE_BYTES {
            return Err(RuleError::FileTooLarge);
        }
        let rules: RuleSet = serde_json::from_slice(input)?;
        Self::compile(rules)
    }

    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, RuleError> {
        let metadata = fs::metadata(path.as_ref())?;
        if metadata.len() > MAX_RULE_FILE_BYTES {
            return Err(RuleError::FileTooLarge);
        }
        Self::from_json_slice(&fs::read(path)?)
    }

    pub fn compile(rule_set: RuleSet) -> Result<Self, RuleError> {
        if rule_set.version != 1 {
            return Err(RuleError::UnsupportedVersion(rule_set.version));
        }
        if rule_set.rules.len() > MAX_RULES {
            return Err(RuleError::TooManyRules);
        }

        let mut ids = HashSet::with_capacity(rule_set.rules.len());
        let mut compiled = Vec::with_capacity(rule_set.rules.len());
        let mut sensitive_needles: Vec<Vec<u8>> = Vec::new();
        let mut insensitive_needles: Vec<Vec<u8>> = Vec::new();
        let mut pattern_count = 0usize;
        let mut total_needle_bytes = 0usize;
        for rule in rule_set.rules {
            if rule.id.trim().is_empty() || !ids.insert(rule.id.clone()) {
                return Err(RuleError::InvalidRuleId(rule.id));
            }
            if rule.name.trim().is_empty() {
                return Err(invalid(&rule.id, "name must not be empty"));
            }
            if !(0.0..=1.0).contains(&rule.confidence) || !rule.confidence.is_finite() {
                return Err(invalid(&rule.id, "confidence must be between 0 and 1"));
            }
            if rule.patterns.is_empty() {
                return Err(invalid(&rule.id, "at least one pattern is required"));
            }

            let mut patterns = Vec::with_capacity(rule.patterns.len());
            for pattern in &rule.patterns {
                pattern_count = pattern_count.saturating_add(1);
                if pattern_count > MAX_PATTERNS {
                    return Err(invalid(
                        &rule.id,
                        &format!("rule set exceeds {MAX_PATTERNS} total patterns"),
                    ));
                }
                let pattern = match pattern {
                    Pattern::Literal {
                        value,
                        case_insensitive,
                    } => {
                        let needle = value.as_bytes().to_vec();
                        validate_needle(&rule.id, &needle)?;
                        total_needle_bytes = total_needle_bytes.saturating_add(needle.len());
                        if total_needle_bytes > MAX_TOTAL_NEEDLE_BYTES {
                            return Err(invalid(
                                &rule.id,
                                &format!(
                                    "rule set exceeds {MAX_TOTAL_NEEDLE_BYTES} total pattern bytes"
                                ),
                            ));
                        }
                        if *case_insensitive {
                            let index = insensitive_needles.len();
                            insensitive_needles.push(needle);
                            CompiledPattern::Insensitive(index)
                        } else {
                            let index = sensitive_needles.len();
                            sensitive_needles.push(needle);
                            CompiledPattern::Sensitive(index)
                        }
                    }
                    Pattern::Hex { value } => {
                        let compact: String = value
                            .chars()
                            .filter(|character| !character.is_ascii_whitespace())
                            .collect();
                        if compact.is_empty() || compact.len() % 2 != 0 {
                            return Err(invalid(
                                &rule.id,
                                "hex pattern must contain a non-empty even number of digits",
                            ));
                        }
                        let needle = hex::decode(&compact).map_err(|_| {
                            invalid(&rule.id, "hex pattern contains a non-hex character")
                        })?;
                        validate_needle(&rule.id, &needle)?;
                        total_needle_bytes = total_needle_bytes.saturating_add(needle.len());
                        if total_needle_bytes > MAX_TOTAL_NEEDLE_BYTES {
                            return Err(invalid(
                                &rule.id,
                                &format!(
                                    "rule set exceeds {MAX_TOTAL_NEEDLE_BYTES} total pattern bytes"
                                ),
                            ));
                        }
                        let index = sensitive_needles.len();
                        sensitive_needles.push(needle);
                        CompiledPattern::Sensitive(index)
                    }
                    Pattern::Sha256 { value } => {
                        let normalized = value.to_ascii_lowercase();
                        if normalized.len() != 64
                            || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit())
                        {
                            return Err(invalid(
                                &rule.id,
                                "sha256 pattern must contain exactly 64 hex digits",
                            ));
                        }
                        CompiledPattern::Sha256(normalized)
                    }
                };
                patterns.push(pattern);
            }

            compiled.push(CompiledRule {
                source: rule,
                patterns,
            });
        }

        let sensitive = build_automaton(&sensitive_needles, false)?;
        let insensitive = build_automaton(&insensitive_needles, true)?;

        Ok(Self {
            version: rule_set.version,
            rules: compiled,
            sensitive,
            insensitive,
            sensitive_count: sensitive_needles.len(),
            insensitive_count: insensitive_needles.len(),
        })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub(crate) fn evaluate(
        &self,
        content: &[u8],
        sha256: &str,
        deadline: Option<Instant>,
    ) -> RuleEvaluation {
        let mut sensitive_matches = vec![false; self.sensitive_count];
        let mut insensitive_matches = vec![false; self.insensitive_count];
        let mut timed_out = deadline.is_some_and(|value| Instant::now() >= value);

        if !timed_out {
            if let Some(automaton) = &self.sensitive {
                for (index, found) in automaton.find_overlapping_iter(content).enumerate() {
                    sensitive_matches[found.pattern().as_usize()] = true;
                    if index % 256 == 0 && deadline.is_some_and(|value| Instant::now() >= value) {
                        timed_out = true;
                        break;
                    }
                }
                timed_out |= deadline.is_some_and(|value| Instant::now() >= value);
            }
        }
        if !timed_out {
            if let Some(automaton) = &self.insensitive {
                for (index, found) in automaton.find_overlapping_iter(content).enumerate() {
                    insensitive_matches[found.pattern().as_usize()] = true;
                    if index % 256 == 0 && deadline.is_some_and(|value| Instant::now() >= value) {
                        timed_out = true;
                        break;
                    }
                }
                timed_out |= deadline.is_some_and(|value| Instant::now() >= value);
            }
        }

        let mut matches = Vec::new();
        if !timed_out {
            for (index, rule) in self.rules.iter().enumerate() {
                if index % 64 == 0 && deadline.is_some_and(|value| Instant::now() >= value) {
                    timed_out = true;
                    break;
                }
                if !rule.source.enabled {
                    continue;
                }
                let matched_patterns = rule
                    .patterns
                    .iter()
                    .filter(|pattern| match pattern {
                        CompiledPattern::Sensitive(index) => sensitive_matches[*index],
                        CompiledPattern::Insensitive(index) => insensitive_matches[*index],
                        CompiledPattern::Sha256(expected) => expected == sha256,
                    })
                    .count();
                let matched = match rule.source.match_mode {
                    MatchMode::Any => matched_patterns > 0,
                    MatchMode::All => matched_patterns == rule.patterns.len(),
                };
                if matched {
                    matches.push(RuleMatch {
                        id: rule.source.id.clone(),
                        name: rule.source.name.clone(),
                        description: rule.source.description.clone(),
                        severity: rule.source.severity,
                        confidence: rule.source.confidence,
                        matched_patterns,
                        total_patterns: rule.patterns.len(),
                    });
                }
            }
        }
        RuleEvaluation { matches, timed_out }
    }
}

fn build_automaton(
    needles: &[Vec<u8>],
    ascii_case_insensitive: bool,
) -> Result<Option<AhoCorasick>, RuleError> {
    if needles.is_empty() {
        return Ok(None);
    }
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(ascii_case_insensitive)
        .build(needles)
        .map(Some)
        .map_err(|error| RuleError::InvalidRule {
            rule_id: "<ruleset>".to_owned(),
            message: format!("cannot compile pattern automaton: {error}"),
        })
}

fn validate_needle(rule_id: &str, needle: &[u8]) -> Result<(), RuleError> {
    if needle.is_empty() {
        return Err(invalid(rule_id, "pattern must not be empty"));
    }
    if needle.len() > MAX_NEEDLE_BYTES {
        return Err(invalid(
            rule_id,
            &format!("pattern exceeds {MAX_NEEDLE_BYTES} bytes"),
        ));
    }
    Ok(())
}

fn invalid(rule_id: &str, message: &str) -> RuleError {
    RuleError::InvalidRule {
        rule_id: rule_id.to_owned(),
        message: message.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_and_matches_each_pattern_type() {
        let input = br#"{
          "version": 1,
          "rules": [{
            "id": "demo", "name": "demo", "severity": "high", "confidence": 0.91,
            "match_mode": "all",
            "patterns": [
              {"type":"literal", "value":"PowerShell", "case_insensitive":true},
              {"type":"hex", "value":"4d 5a"},
              {"type":"sha256", "value":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
            ]
          }]
        }"#;
        let rules = CompiledRuleSet::from_json_slice(input).unwrap();
        let evaluation = rules.evaluate(
            b"MZ...powershell...",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            None,
        );
        assert_eq!(evaluation.matches.len(), 1);
        assert_eq!(evaluation.matches[0].matched_patterns, 3);
        assert!(!evaluation.timed_out);
    }

    #[test]
    fn rejects_duplicate_ids_and_invalid_hex_atomically() {
        let duplicate = br#"{"version":1,"rules":[
          {"id":"x","name":"x","severity":"low","patterns":[{"type":"literal","value":"x"}]},
          {"id":"x","name":"x","severity":"low","patterns":[{"type":"literal","value":"y"}]}
        ]}"#;
        assert!(matches!(
            CompiledRuleSet::from_json_slice(duplicate),
            Err(RuleError::InvalidRuleId(_))
        ));

        let invalid_hex = br#"{"version":1,"rules":[
          {"id":"x","name":"x","severity":"low","patterns":[{"type":"hex","value":"ABC"}]}
        ]}"#;
        assert!(matches!(
            CompiledRuleSet::from_json_slice(invalid_hex),
            Err(RuleError::InvalidRule { .. })
        ));
    }

    #[test]
    fn rejects_unknown_fields() {
        let input = br#"{"version":1,"surprise":true,"rules":[]}"#;
        assert!(matches!(
            CompiledRuleSet::from_json_slice(input),
            Err(RuleError::Json(_))
        ));
    }
}
