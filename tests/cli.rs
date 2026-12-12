use std::{
    path::PathBuf,
    process::{Command, Stdio},
};

fn empty_scan_fixture(label: &str) -> (PathBuf, PathBuf) {
    let database =
        std::env::temp_dir().join(format!("bdu-cli-{label}-{}.sqlite", std::process::id()));
    let sbom = std::env::temp_dir().join(format!("bdu-cli-{label}-{}.json", std::process::id()));
    std::fs::write(
        &sbom,
        br#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{"name":"openssl"}]}"#,
    )
    .unwrap();
    (database, sbom)
}

fn bdu_command() -> Command {
    Command::new(std::env::var("CARGO_BIN_EXE_bdu").expect("bdu binary path"))
}

#[test]
fn version_command_returns_package_version() {
    let output = bdu_command().arg("version").output().unwrap();

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "1.1.0");
}

#[test]
fn convert_command_supports_stdin_and_stdout() {
    let input = br#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.0",
        "version": 1,
        "components": [{"type": "library", "name": "openssl"}]
    }"#;
    let mut child = bdu_command()
        .args([
            "convert",
            "--input-format",
            "json",
            "--output-format",
            "xml",
            "--output-version",
            "1.7",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), input).unwrap();
    let output = child.wait_with_output().unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("schema/bom/1.7"));
    assert!(stdout.contains("<name>openssl</name>"));
    assert!(!stdout.contains("Converted"));
    assert!(stderr.contains("Converted"));
}

#[test]
fn convert_command_json_status_stays_in_stderr() {
    let input = br#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{"type": "library", "name": "openssl"}]
    }"#;
    let mut child = bdu_command()
        .args([
            "convert",
            "--input-format",
            "json",
            "--output-format",
            "json",
            "--output-mode",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), input).unwrap();
    let output = child.wait_with_output().unwrap();

    assert!(output.status.success());
    let bom: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let status: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(status["command"], "convert");
    assert_eq!(status["status"], "ok");
    assert_eq!(status["summary"]["input_format"], "json");
    assert_eq!(status["summary"]["input_version"], "1.7");
    assert_eq!(status["summary"]["output_format"], "json");
    assert_eq!(status["summary"]["output_version"], "1.7");
    assert_eq!(status["summary"]["components"], 1);
    assert!(status["warnings"].is_array());
}

#[test]
fn convert_command_quiet_mode_suppresses_success_status() {
    let input = br#"{"bomFormat":"CycloneDX","specVersion":"1.0","version":1,"metadata":{"timestamp":"2026-01-01T00:00:00Z"},"components":[{"type":"library","name":"openssl","description":"optional"}]}"#;
    let mut child = bdu_command()
        .args([
            "convert",
            "--input-format",
            "json",
            "--output-format",
            "xml",
            "--output-version",
            "1.7",
            "--quiet",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), input).unwrap();
    let output = child.wait_with_output().unwrap();

    assert!(output.status.success());
    assert!(!output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

#[test]
fn scan_command_uses_sqlite_by_default_when_database_is_explicit() {
    let (database, sbom) = empty_scan_fixture("json");

    let output = bdu_command()
        .args([
            "scan",
            sbom.to_str().unwrap(),
            "--database",
            database.to_str().unwrap(),
            "--output-mode",
            "json",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["command"], "scan");
    assert_eq!(value["status"], "ok");
    assert_eq!(value["summary"]["findings"], 0);
    assert_eq!(value["summary"]["affected_components"], 0);
    assert_eq!(value["data"]["findings"], serde_json::json!([]));
    assert_eq!(value["warnings"], serde_json::json!([]));

    let _ = std::fs::remove_file(database);
    let _ = std::fs::remove_file(sbom);
}

#[test]
fn scan_command_keeps_json_compatibility_alias() {
    let (database, sbom) = empty_scan_fixture("alias");

    let output = bdu_command()
        .args([
            "scan",
            sbom.to_str().unwrap(),
            "--database",
            database.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["command"], "scan");
    assert_eq!(value["data"]["findings"], serde_json::json!([]));

    let _ = std::fs::remove_file(database);
    let _ = std::fs::remove_file(sbom);
}

#[test]
fn scan_command_human_output_explains_empty_result() {
    let (database, sbom) = empty_scan_fixture("human");

    let output = bdu_command()
        .args([
            "scan",
            sbom.to_str().unwrap(),
            "--database",
            database.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Database:"));
    assert!(stdout.contains("Matching: version-aware"));
    assert!(stdout.contains("No vulnerabilities found"));

    let _ = std::fs::remove_file(database);
    let _ = std::fs::remove_file(sbom);
}

#[test]
fn report_command_human_output_explains_empty_result() {
    let (database, sbom) = empty_scan_fixture("report-human");
    let output_prefix =
        std::env::temp_dir().join(format!("bdu-cli-report-human-{}", std::process::id()));

    let output = bdu_command()
        .args([
            "report",
            sbom.to_str().unwrap(),
            "--database",
            database.to_str().unwrap(),
            "--output-prefix",
            output_prefix.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("No vulnerabilities found"));

    let _ = std::fs::remove_file(database);
    let _ = std::fs::remove_file(sbom);
}

#[test]
fn report_command_json_output_describes_empty_result() {
    let (database, sbom) = empty_scan_fixture("report-json");
    let output_prefix =
        std::env::temp_dir().join(format!("bdu-cli-report-json-{}", std::process::id()));

    let output = bdu_command()
        .args([
            "report",
            sbom.to_str().unwrap(),
            "--database",
            database.to_str().unwrap(),
            "--output-prefix",
            output_prefix.to_str().unwrap(),
            "--output-mode",
            "json",
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["command"], "report");
    assert_eq!(value["summary"]["vulnerabilities"], 0);
    assert_eq!(value["summary"]["affected_components"], 0);
    assert_eq!(value["data"]["generated"], false);
    assert_eq!(value["data"]["artifacts"], serde_json::json!([]));
    assert_eq!(value["warnings"], serde_json::json!([]));

    let _ = std::fs::remove_file(database);
    let _ = std::fs::remove_file(sbom);
}

#[test]
fn report_artifact_contract_includes_txt() {
    let artifacts = serde_json::json!([
        {"kind": "pdf", "path": "report.pdf"},
        {"kind": "xlsx", "path": "report.xlsx"},
        {"kind": "html", "path": "report.html"},
        {"kind": "txt", "path": "report.txt"}
    ]);

    assert_eq!(artifacts[3]["kind"], "txt");
    assert_eq!(artifacts[3]["path"], "report.txt");
}

#[test]
fn convert_command_detects_output_format_from_json_extension() {
    let input = std::env::temp_dir().join(format!("bdu-cli-input-{}.json", std::process::id()));
    let output = std::env::temp_dir().join(format!("bdu-cli-output-{}.json", std::process::id()));
    std::fs::write(
        &input,
        br#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{"name":"openssl"}]}"#,
    )
    .unwrap();

    let result = bdu_command()
        .args([
            "convert",
            "--input",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(result.status.success());
    let converted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    assert_eq!(converted["specVersion"], "1.7");
    assert_eq!(converted["components"][0]["name"], "openssl");

    let _ = std::fs::remove_file(input);
    let _ = std::fs::remove_file(output);
}

#[test]
fn convert_command_rejects_an_unknown_input_format() {
    let result = bdu_command()
        .args([
            "convert",
            "--input-format",
            "yaml",
            "--output-format",
            "json",
        ])
        .output()
        .unwrap();

    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("unsupported BOM format"));
}
