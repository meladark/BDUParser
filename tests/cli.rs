use std::process::{Command, Stdio};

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
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), input).unwrap();
    let output = child.wait_with_output().unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("schema/bom/1.7"));
    assert!(stdout.contains("<name>openssl</name>"));
}

#[test]
fn scan_command_uses_sqlite_by_default_when_database_is_explicit() {
    let database = std::env::temp_dir().join(format!("bdu-cli-{}.sqlite", std::process::id()));
    let sbom = std::env::temp_dir().join(format!("bdu-cli-{}.json", std::process::id()));
    std::fs::write(
        &sbom,
        br#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{"name":"openssl"}]}"#,
    )
    .unwrap();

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
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "[]");

    let _ = std::fs::remove_file(database);
    let _ = std::fs::remove_file(sbom);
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
