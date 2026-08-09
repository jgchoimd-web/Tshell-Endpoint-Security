use std::fs;

use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tshell_core::{
    CompiledRuleSet, FileScanner, QuarantineManager, RestoreOptions, ScanLimits, Verdict,
};

#[test]
fn custom_rules_scan_quarantine_and_restore_workflow() {
    let temp = tempdir().unwrap();
    let suspicious_path = temp.path().join("operator-script.txt");
    let hash_path = temp.path().join("known-sample.bin");
    fs::write(&suspicious_path, b"ACME-DEMO-DOWNLOADER").unwrap();
    fs::write(&hash_path, b"known malicious test fixture").unwrap();
    let digest = hex::encode(Sha256::digest(b"known malicious test fixture"));
    let rules = format!(
        r#"{{
          "version": 1,
          "rules": [
            {{
              "id":"generic", "name":"Generic operator literal", "severity":"high",
              "confidence":0.9, "patterns":[{{"type":"literal","value":"ACME-DEMO-DOWNLOADER"}}]
            }},
            {{
              "id":"exact-hash", "name":"Exact critical hash", "severity":"critical",
              "confidence":1.0, "patterns":[{{"type":"sha256","value":"{digest}"}}]
            }}
          ]
        }}"#
    );
    let scanner = FileScanner::new(
        ScanLimits::default(),
        CompiledRuleSet::from_json_slice(rules.as_bytes()).unwrap(),
    )
    .unwrap();

    let suspicious = scanner.scan_file(&suspicious_path);
    assert_eq!(suspicious.verdict, Verdict::Suspicious);
    let malicious = scanner.scan_file(&hash_path);
    assert_eq!(malicious.verdict, Verdict::Malicious);
    assert!(malicious.signals.iter().any(|signal| {
        signal.code == "custom_signature_match" && signal.rule_id.as_deref() == Some("exact-hash")
    }));

    let quarantine = QuarantineManager::new(temp.path().join("quarantine")).unwrap();
    let entry = quarantine
        .quarantine_file_with_limit(&hash_path, Some("Exact critical hash".to_owned()), 1024)
        .unwrap();
    assert!(!hash_path.exists());
    quarantine
        .restore(entry.id, RestoreOptions::default())
        .unwrap();
    assert_eq!(
        fs::read(hash_path).unwrap(),
        b"known malicious test fixture"
    );
}
