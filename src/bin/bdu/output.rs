use std::collections::HashSet;

use bdu_parser::{bd::Bugs, storage::BduUpdateStats};
use clap::ValueEnum;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputMode {
    Human,
    Json,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct Artifact {
    pub kind: String,
    pub path: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct CliEnvelope {
    pub command: String,
    pub status: String,
    pub summary: Value,
    pub data: Value,
    pub warnings: Vec<String>,
}

pub(crate) fn scan_envelope(sbom: &str, database: &str, full: bool, bugs: &[Bugs]) -> CliEnvelope {
    CliEnvelope {
        command: "scan".to_string(),
        status: "ok".to_string(),
        summary: scan_summary(sbom, database, full, bugs),
        data: json!({
            "findings": bugs,
        }),
        warnings: Vec::new(),
    }
}

pub(crate) fn update_envelope(database: &str, stats: BduUpdateStats) -> CliEnvelope {
    CliEnvelope {
        command: "update".to_string(),
        status: "ok".to_string(),
        summary: json!({
            "database": database,
            "total_records": stats.total_records,
        }),
        data: json!({
            "new_records": stats.new_records,
            "updated_records": stats.updated_records,
            "unchanged_records": stats.unchanged_records,
            "total_records": stats.total_records,
        }),
        warnings: Vec::new(),
    }
}

pub(crate) fn report_envelope(
    sbom: &str,
    database: &str,
    full: bool,
    bugs: &[Bugs],
    artifacts: &[Artifact],
) -> CliEnvelope {
    let mut envelope = CliEnvelope {
        command: "report".to_string(),
        status: "ok".to_string(),
        summary: scan_summary(sbom, database, full, bugs),
        data: json!({
            "generated": !artifacts.is_empty(),
            "artifacts": artifacts,
        }),
        warnings: Vec::new(),
    };
    envelope.summary["vulnerabilities"] = envelope.summary["findings"].clone();
    envelope.summary.as_object_mut().unwrap().remove("findings");
    envelope
}

pub(crate) fn convert_envelope(
    input_format: &str,
    input_version: &str,
    output_format: &str,
    output_version: &str,
    component_count: usize,
    warnings: Vec<String>,
    destination: Option<&str>,
) -> CliEnvelope {
    let warning_count = warnings.len();
    CliEnvelope {
        command: "convert".to_string(),
        status: "ok".to_string(),
        summary: json!({
            "input_format": input_format,
            "input_version": input_version,
            "output_format": output_format,
            "output_version": output_version,
            "components": component_count,
            "warnings": warning_count,
            "destination": destination,
        }),
        data: json!({}),
        warnings,
    }
}

pub(crate) fn render_scan_human(sbom: &str, database: &str, full: bool, bugs: &[Bugs]) -> String {
    let summary = scan_summary(sbom, database, full, bugs);
    let mut output = format!(
        "SBOM: {}\nDatabase: {}\nMatching: {}\nFindings: {}\nAffected components: {}\nSeverity: {}\n",
        sbom,
        database,
        summary["matching"].as_str().unwrap_or_default(),
        summary["findings"],
        summary["affected_components"],
        format_severity_summary(&summary["by_severity"]),
    );

    if bugs.is_empty() {
        output.push_str("No vulnerabilities found.\n");
        return output;
    }

    output.push_str("\nVulnerabilities:\n");
    for (index, bug) in bugs.iter().enumerate() {
        let version = bug.component.version.as_deref().unwrap_or("unknown");
        output.push_str(&format!(
            "{}. {}@{} {}\n",
            index + 1,
            bug.component.name,
            version,
            bug.vuln.id
        ));
        if let Some(purl) = bug.component.purl.as_deref() {
            output.push_str(&format!("   purl: {}\n", purl));
        }
        if let Some(severity) = bug.vuln.severity.as_deref() {
            output.push_str(&format!("   severity: {}\n", severity));
        }
        if let Some(cvss2) = bug.vuln.cvss2.as_deref() {
            output.push_str(&format!("   CVSS 2: {}\n", cvss2));
        }
        if let Some(cvss3) = bug.vuln.cvss3.as_deref() {
            output.push_str(&format!("   CVSS 3: {}\n", cvss3));
        }
        if let Some(description) = bug.vuln.desc_vuln.as_deref() {
            output.push_str(&format!("   description: {}\n", description));
        }
        if let Some(fix) = bug.vuln.possible_fix.as_deref() {
            output.push_str(&format!("   fix: {}\n", fix));
        }
        if let Some(sources) = bug.vuln.source_sites.as_ref() {
            if !sources.is_empty() {
                output.push_str(&format!("   sources: {}\n", sources.join(", ")));
            }
        }
    }
    output
}

pub(crate) fn render_update_human(database: &str, stats: BduUpdateStats) -> String {
    format!(
        "Database: {}\nBDU update completed.\nNew: {}\nUpdated: {}\nUnchanged: {}\nTotal: {}\n",
        database,
        stats.new_records,
        stats.updated_records,
        stats.unchanged_records,
        stats.total_records,
    )
}

pub(crate) fn render_report_human(
    sbom: &str,
    database: &str,
    full: bool,
    bugs: &[Bugs],
    artifacts: &[Artifact],
) -> String {
    let summary = scan_summary(sbom, database, full, bugs);
    let mut output = format!(
        "SBOM: {}\nDatabase: {}\nMatching: {}\nVulnerabilities: {}\nAffected components: {}\n",
        sbom,
        database,
        summary["matching"].as_str().unwrap_or_default(),
        summary["findings"],
        summary["affected_components"],
    );
    if artifacts.is_empty() {
        output.push_str("No vulnerabilities found; reports were not generated.\n");
    } else {
        output.push_str("Reports:\n");
        for artifact in artifacts {
            output.push_str(&format!("- {}: {}\n", artifact.kind, artifact.path));
        }
    }
    output
}

pub(crate) fn render_convert_human(envelope: &CliEnvelope) -> String {
    format!(
        "Converted {} {} -> {} {} ({} components, {} warnings){}\n",
        envelope.summary["input_format"],
        envelope.summary["input_version"],
        envelope.summary["output_format"],
        envelope.summary["output_version"],
        envelope.summary["components"],
        envelope.summary["warnings"],
        envelope.summary["destination"]
            .as_str()
            .map(|path| format!(", destination: {}", path))
            .unwrap_or_default(),
    )
}

fn scan_summary(sbom: &str, database: &str, full: bool, bugs: &[Bugs]) -> Value {
    let mut components = HashSet::new();
    let mut by_severity = [
        ("critical", 0usize),
        ("high", 0),
        ("medium", 0),
        ("low", 0),
        ("info", 0),
        ("unknown", 0),
    ];

    for bug in bugs {
        components.insert(component_identity(bug));
        let bucket = normalize_severity(bug.vuln.severity.as_deref());
        if let Some((_, count)) = by_severity.iter_mut().find(|(name, _)| *name == bucket) {
            *count += 1;
        }
    }

    json!({
        "sbom": sbom,
        "database": database,
        "matching": if full { "full" } else { "version-aware" },
        "findings": bugs.len(),
        "affected_components": components.len(),
        "by_severity": {
            "critical": by_severity[0].1,
            "high": by_severity[1].1,
            "medium": by_severity[2].1,
            "low": by_severity[3].1,
            "info": by_severity[4].1,
            "unknown": by_severity[5].1,
        },
    })
}

fn component_identity(bug: &Bugs) -> String {
    bug.component.purl.clone().unwrap_or_else(|| {
        format!(
            "{}|{}|{}",
            bug.component.group.as_deref().unwrap_or_default(),
            bug.component.name,
            bug.component.version.as_deref().unwrap_or_default(),
        )
    })
}

fn normalize_severity(value: Option<&str>) -> &'static str {
    match value
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" | "критический" | "критическая" => "critical",
        "high" | "высокий" | "высокая" => "high",
        "medium" | "средний" | "средняя" => "medium",
        "low" | "низкий" | "низкая" => "low",
        "info" | "информация" | "информационный" => "info",
        _ => "unknown",
    }
}

fn format_severity_summary(value: &Value) -> String {
    ["critical", "high", "medium", "low", "info", "unknown"]
        .into_iter()
        .map(|key| format!("{}={}", key, value[key]))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use bdu_parser::{bd::Bugs, storage::BduUpdateStats};
    use serde_json::json;

    use super::{
        Artifact, render_report_human, render_scan_human, report_envelope, scan_envelope,
        update_envelope,
    };

    fn bug(name: &str, version: &str, purl: Option<&str>, severity: Option<&str>) -> Bugs {
        serde_json::from_value(json!({
            "component": {
                "type": "library",
                "name": name,
                "version": version,
                "purl": purl,
            },
            "vuln": {
                "id": format!("BDU:{name}"),
                "severity": severity,
                "cvss2": "5.0",
                "cvss3": "7.5",
                "versions": [],
                "cwe": {}
            }
        }))
        .unwrap()
    }

    #[test]
    fn scan_envelope_has_the_common_top_level_fields() {
        let value =
            serde_json::to_value(scan_envelope("bom.json", "bdu.sqlite", false, &[])).unwrap();

        let object = value.as_object().unwrap();
        assert_eq!(object.len(), 5);
        for field in ["command", "status", "summary", "data", "warnings"] {
            assert!(object.contains_key(field), "missing field {field}");
        }
    }

    #[test]
    fn scan_summary_deduplicates_components_by_purl_and_fallback_identity() {
        let bugs = vec![
            bug("openssl", "3.0.0", Some("pkg:openssl@3.0.0"), Some("high")),
            bug(
                "openssl-copy",
                "3.0.0",
                Some("pkg:openssl@3.0.0"),
                Some("low"),
            ),
            bug("zlib", "1.2.0", None, Some("medium")),
            bug("zlib", "1.2.0", None, Some("medium")),
        ];

        let value =
            serde_json::to_value(scan_envelope("bom.json", "bdu.sqlite", false, &bugs)).unwrap();

        assert_eq!(value["summary"]["findings"], 4);
        assert_eq!(value["summary"]["affected_components"], 2);
    }

    #[test]
    fn scan_summary_buckets_missing_and_unknown_severity_as_unknown() {
        let bugs = vec![
            bug("openssl", "3.0.0", None, None),
            bug("zlib", "1.2.0", None, Some("other")),
        ];

        let value =
            serde_json::to_value(scan_envelope("bom.json", "bdu.sqlite", false, &bugs)).unwrap();

        assert_eq!(value["summary"]["by_severity"]["unknown"], 2);
    }

    #[test]
    fn scan_findings_keep_both_cvss_values() {
        let value = serde_json::to_value(scan_envelope(
            "bom.json",
            "bdu.sqlite",
            false,
            &[bug("openssl", "3.0.0", None, Some("high"))],
        ))
        .unwrap();

        assert_eq!(value["data"]["findings"][0]["vuln"]["cvss2"], "5.0");
        assert_eq!(value["data"]["findings"][0]["vuln"]["cvss3"], "7.5");
    }

    #[test]
    fn empty_scan_human_output_is_explicit_without_null_values() {
        let rendered = render_scan_human("bom.json", "bdu.sqlite", false, &[]);

        assert!(rendered.contains("No vulnerabilities found"));
        assert!(!rendered.contains("null"));
    }

    #[test]
    fn update_envelope_reports_all_record_counters() {
        let value = serde_json::to_value(update_envelope(
            "bdu.sqlite",
            BduUpdateStats {
                new_records: 2,
                updated_records: 1,
                unchanged_records: 3,
                total_records: 6,
            },
        ))
        .unwrap();

        assert_eq!(value["command"], "update");
        assert_eq!(value["data"]["new_records"], 2);
        assert_eq!(value["data"]["updated_records"], 1);
        assert_eq!(value["data"]["unchanged_records"], 3);
        assert_eq!(value["data"]["total_records"], 6);
    }

    #[test]
    fn report_envelope_lists_generated_artifacts() {
        let artifacts = vec![
            Artifact {
                kind: "pdf".to_string(),
                path: "report.pdf".to_string(),
            },
            Artifact {
                kind: "xlsx".to_string(),
                path: "report.xlsx".to_string(),
            },
            Artifact {
                kind: "html".to_string(),
                path: "report.html".to_string(),
            },
            Artifact {
                kind: "txt".to_string(),
                path: "report.txt".to_string(),
            },
        ];

        let value = serde_json::to_value(report_envelope(
            "bom.json",
            "bdu.sqlite",
            false,
            &[],
            &artifacts,
        ))
        .unwrap();

        assert_eq!(value["command"], "report");
        assert_eq!(value["data"]["generated"], true);
        assert_eq!(value["data"]["artifacts"].as_array().unwrap().len(), 4);
        assert_eq!(value["data"]["artifacts"][3]["kind"], "txt");
        assert_eq!(value["data"]["artifacts"][3]["path"], "report.txt");
    }

    #[test]
    fn empty_report_human_output_is_explicit() {
        let rendered = render_report_human("bom.json", "bdu.sqlite", false, &[], &[]);

        assert!(rendered.contains("Matching: version-aware"));
        assert!(rendered.contains("No vulnerabilities found"));
        assert!(!rendered.contains("null"));
    }
}
