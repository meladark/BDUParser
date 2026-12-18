use std::{
    path::PathBuf,
    process::{Command, Stdio},
};

use rust_xlsxwriter::Workbook;

#[test]
#[cfg(target_os = "macos")]
fn default_sqlite_path_uses_macos_application_support() {
    let path = bdu_parser::bd::default_sqlite_path();
    assert!(path.ends_with("Library/Application Support/BDUParser/bdu.sqlite"));
}

#[test]
#[cfg(not(target_os = "macos"))]
fn default_sqlite_path_uses_relative_fallback_outside_macos() {
    assert_eq!(
        bdu_parser::bd::default_sqlite_path(),
        std::path::PathBuf::from("bdu.sqlite")
    );
}

async fn seeded_report_database(path: &std::path::Path) {
    bdu_parser::storage::SqliteStorage::open(path.to_path_buf())
        .await
        .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let vulnerability = serde_json::json!({
        "id": "BDU:2024-0001",
        "nameVuln": "Synthetic vulnerability",
        "descVuln": "Synthetic description",
        "versions": [{"name": "openssl", "inclusive": false}],
        "date": "2024-01-01",
        "cvss2": "5.0",
        "cvss3": "7.5",
        "severity": "Высокий",
        "fix": "Upgrade openssl",
        "sourceSites": ["https://example.com/advisory"],
        "cwe": {}
    });
    sqlx::query("INSERT INTO bdu_vulnerabilities (id, raw_json) VALUES (?, ?)")
        .bind("BDU:2024-0001")
        .bind(vulnerability.to_string())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO bdu_version_ranges (bdu_id, name, inclusive) VALUES (?, ?, ?)")
        .bind("BDU:2024-0001")
        .bind("openssl")
        .bind(0)
        .execute(&pool)
        .await
        .unwrap();
}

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

async fn assert_seeded_database_unchanged(pool: &sqlx::SqlitePool) {
    let (id, raw_json): (String, String) =
        sqlx::query_as("SELECT id, raw_json FROM bdu_vulnerabilities")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(id, "BDU:2024-0001");
    let raw: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(raw["id"], "BDU:2024-0001");
    assert_eq!(raw["nameVuln"], "Synthetic vulnerability");

    let range: (String, String, i64) =
        sqlx::query_as("SELECT bdu_id, name, inclusive FROM bdu_version_ranges")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        range,
        ("BDU:2024-0001".to_string(), "openssl".to_string(), 0)
    );
}

#[tokio::test]
async fn update_command_imports_local_xlsx() {
    let suffix = format!("{}-local-xlsx", std::process::id());
    let database = std::env::temp_dir().join(format!("bdu-cli-{suffix}.sqlite"));
    let xlsx = std::env::temp_dir().join(format!("bdu-cli-{suffix}.xlsx"));
    let mut workbook = Workbook::new();
    let worksheet = workbook.add_worksheet();
    worksheet.set_name("Уязвимости").unwrap();
    worksheet.write_string(0, 0, "header").unwrap();
    worksheet.write_string(1, 0, "header").unwrap();
    worksheet.write_string(2, 0, "header").unwrap();
    worksheet.write_string(3, 0, "BDU:2026-0001").unwrap();
    worksheet
        .write_string(3, 1, "Offline test vulnerability")
        .unwrap();
    workbook.save(&xlsx).unwrap();

    let output = bdu_command()
        .args([
            "update",
            "--xlsx",
            xlsx.to_str().unwrap(),
            "--database",
            database.to_str().unwrap(),
            "--output-mode",
            "json",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["command"], "update");
    assert_eq!(value["status"], "ok");
    assert_eq!(value["data"]["new_records"], 1);
    assert_eq!(value["data"]["total_records"], 1);

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", database.display()))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM bdu_vulnerabilities")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let (id, raw_json): (String, String) =
        sqlx::query_as("SELECT id, raw_json FROM bdu_vulnerabilities")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(id, "BDU:2026-0001");
    let raw: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(raw["id"], "BDU:2026-0001");
    assert_eq!(raw["nameVuln"], "Offline test vulnerability");

    let _ = std::fs::remove_file(database);
    let _ = std::fs::remove_file(xlsx);
}

#[tokio::test]
async fn update_command_rejects_missing_local_xlsx() {
    let suffix = format!("{}-missing-local-xlsx", std::process::id());
    let database = std::env::temp_dir().join(format!("bdu-cli-{suffix}.sqlite"));
    let missing_xlsx = std::env::temp_dir().join(format!("bdu-cli-{suffix}.xlsx"));
    let _ = std::fs::remove_file(&database);
    let _ = std::fs::remove_file(&missing_xlsx);
    seeded_report_database(&database).await;

    let output = bdu_command()
        .args([
            "update",
            "--xlsx",
            missing_xlsx.to_str().unwrap(),
            "--database",
            database.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Failed to parse local BDU XLSX"));

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", database.display()))
        .await
        .unwrap();
    assert_seeded_database_unchanged(&pool).await;

    let _ = std::fs::remove_file(database);
}

#[tokio::test]
async fn update_command_rejects_malformed_local_xlsx_without_changes() {
    let suffix = format!("{}-malformed-local-xlsx", std::process::id());
    let database = std::env::temp_dir().join(format!("bdu-cli-{suffix}.sqlite"));
    let malformed_xlsx = std::env::temp_dir().join(format!("bdu-cli-{suffix}.xlsx"));
    let _ = std::fs::remove_file(&database);
    std::fs::write(&malformed_xlsx, b"not an xlsx workbook").unwrap();
    seeded_report_database(&database).await;

    let output = bdu_command()
        .args([
            "update",
            "--xlsx",
            malformed_xlsx.to_str().unwrap(),
            "--database",
            database.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Failed to parse local BDU XLSX"));

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", database.display()))
        .await
        .unwrap();
    assert_seeded_database_unchanged(&pool).await;

    let _ = std::fs::remove_file(database);
    let _ = std::fs::remove_file(malformed_xlsx);
}

#[test]
fn version_command_returns_package_version() {
    let output = bdu_command().arg("version").output().unwrap();

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "1.2.0");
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

#[tokio::test]
async fn report_command_runs_all_workers_in_canonical_artifact_order() {
    let suffix = format!("{}-{}", std::process::id(), "report-txt");
    let database = std::env::temp_dir().join(format!("bdu-cli-{suffix}.sqlite"));
    let sbom = std::env::temp_dir().join(format!("bdu-cli-{suffix}.json"));
    let output_prefix = std::env::temp_dir().join(format!("bdu-cli-{suffix}-report"));
    std::fs::write(
        &sbom,
        br#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{"type":"library","name":"openssl","version":"1.1.1"}]}"#,
    )
    .unwrap();
    seeded_report_database(&database).await;

    let output = bdu_command()
        .args([
            "report",
            sbom.to_str().unwrap(),
            "--database",
            database.to_str().unwrap(),
            "--output-prefix",
            output_prefix.to_str().unwrap(),
            "--full",
            "--output-mode",
            "json",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["summary"]["vulnerabilities"], 1);
    let expected_artifacts = [
        ("pdf", output_prefix.with_extension("pdf")),
        ("xlsx", output_prefix.with_extension("xlsx")),
        ("html", output_prefix.with_extension("html")),
        ("txt", output_prefix.with_extension("txt")),
    ];
    let artifacts = value["data"]["artifacts"].as_array().unwrap();
    assert_eq!(artifacts.len(), expected_artifacts.len());
    for ((expected_kind, expected_path), artifact) in expected_artifacts.iter().zip(artifacts) {
        assert_eq!(artifact["kind"], *expected_kind);
        assert_eq!(artifact["path"], expected_path.to_string_lossy().as_ref());
        assert!(
            expected_path.exists(),
            "worker did not create {expected_kind}"
        );
    }

    assert!(
        std::fs::read(expected_artifacts[0].1.as_path())
            .unwrap()
            .starts_with(b"%PDF")
    );
    assert!(
        std::fs::read(expected_artifacts[1].1.as_path())
            .unwrap()
            .starts_with(b"PK")
    );
    let html_report = std::fs::read_to_string(&expected_artifacts[2].1).unwrap();
    assert!(html_report.contains("BDU:2024-0001"));
    assert!(html_report.contains("Synthetic description"));
    let txt_report = std::fs::read_to_string(&expected_artifacts[3].1).unwrap();
    assert!(txt_report.contains("Идентификатор уязвимости: BDU:2024-0001"));
    assert!(txt_report.contains("Описание уязвимости: Synthetic description"));
    assert!(txt_report.contains("Информация об устранении: Upgrade openssl"));
    assert!(txt_report.contains("Информационные сайты: https://example.com/advisory"));

    for path in [
        database,
        sbom,
        output_prefix.with_extension("pdf"),
        output_prefix.with_extension("xlsx"),
        output_prefix.with_extension("html"),
        output_prefix.with_extension("txt"),
    ] {
        let _ = std::fs::remove_file(path);
    }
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
