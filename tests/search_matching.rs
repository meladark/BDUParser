use std::{collections::HashSet, path::PathBuf};

use bdu_parser::{bd::BD, get_txt};
use rust_xlsxwriter::Workbook;
use serde_json::json;
use sqlx::SqlitePool;
use tempdir::TempDir;

fn database_path(temp_dir: &TempDir, label: &str) -> PathBuf {
    temp_dir.path().join(format!("{label}.sqlite"))
}

fn write_bdu_fixture(path: &std::path::Path) {
    let mut workbook = Workbook::new();
    let worksheet = workbook.add_worksheet();
    worksheet.set_name("Уязвимости").unwrap();
    worksheet.write_string(0, 0, "header").unwrap();
    worksheet.write_string(1, 0, "header").unwrap();
    worksheet.write_string(2, 0, "header").unwrap();

    worksheet.write_string(3, 0, "BDU:openssl").unwrap();
    worksheet.write_string(3, 4, "OpenSSL").unwrap();
    worksheet.write_string(3, 5, "3.0.0 (OpenSSL)").unwrap();

    worksheet.write_string(4, 0, "BDU:backports").unwrap();
    worksheet.write_string(4, 4, "backports.tarfile").unwrap();
    worksheet
        .write_string(4, 5, "1.2.0 (backports.tarfile)")
        .unwrap();

    worksheet.write_string(5, 0, "BDU:vendor-widget").unwrap();
    worksheet.write_string(5, 3, "Acme Corp").unwrap();
    worksheet.write_string(5, 4, "Widget").unwrap();
    worksheet.write_string(5, 5, "1.0 (Widget)").unwrap();
    worksheet.write_string(6, 0, "BDU:npm-core").unwrap();
    worksheet.write_string(6, 4, "core").unwrap();
    worksheet.write_string(6, 5, "1.0.0 (core)").unwrap();

    workbook.save(path).unwrap();
}

fn write_sbom_fixture(path: &std::path::Path) {
    std::fs::write(
        path,
        serde_json::to_vec(&json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "version": 1,
            "components": [
                {"name": "openssl", "version": "3.0.0"},
                {"name": "not-openssl", "version": "3.0.0"},
                {"name": "generated-name", "version": "1.2.0", "purl": "pkg:pypi/backports.tarfile@1.2.0"},
                {"group": "Acme Corp", "name": "Widget", "version": "1.0"},
                {"name": "angular-wrapper", "version": "1.0.0", "purl": "pkg:npm/%40angular/core@1.0.0"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn matches_normalized_and_purl_candidates_without_near_name_false_positive() {
    let temp_dir = TempDir::new("search-matching").unwrap();
    let database_path = database_path(&temp_dir, "synthetic");
    let xlsx_path = temp_dir.path().join("vullist.xlsx");
    let sbom_path = temp_dir.path().join("bom.json");
    write_bdu_fixture(&xlsx_path);
    write_sbom_fixture(&sbom_path);

    let database = BD::sqlite(&database_path).await.unwrap();
    database
        .update_with_stats_from_xlsx(&xlsx_path)
        .await
        .unwrap();
    let sbom = sbom_path.to_string_lossy().into_owned();
    let findings = database.find(&sbom, false).await.unwrap();
    let ids = findings
        .into_iter()
        .map(|finding| finding.vuln.id)
        .collect::<HashSet<_>>();

    assert_eq!(
        ids,
        HashSet::from([
            "BDU:openssl".to_string(),
            "BDU:backports".to_string(),
            "BDU:vendor-widget".to_string(),
        ])
    );
    let ranged_findings = database.find(&sbom, false).await.unwrap();
    for finding in &ranged_findings {
        assert!(!finding.vuln.versions.is_empty());
        let expected_name = match finding.vuln.id.as_str() {
            "BDU:openssl" => "OpenSSL",
            "BDU:backports" => "backports.tarfile",
            "BDU:vendor-widget" => "Widget",
            id => panic!("unexpected vulnerability {id}"),
        };
        assert_eq!(finding.vuln.versions[0].name, expected_name);
    }

    let full_findings = database.find(&sbom, true).await.unwrap();
    let full_ids = full_findings
        .iter()
        .map(|finding| finding.vuln.id.clone())
        .collect::<HashSet<_>>();
    assert_eq!(full_ids, ids);
    let ranged_payloads = ranged_findings
        .iter()
        .map(|finding| {
            (
                finding.vuln.id.clone(),
                serde_json::to_string(&finding.vuln).unwrap(),
            )
        })
        .collect::<std::collections::HashMap<_, _>>();
    let full_payloads = full_findings
        .iter()
        .map(|finding| {
            (
                finding.vuln.id.clone(),
                serde_json::to_string(&finding.vuln).unwrap(),
            )
        })
        .collect::<std::collections::HashMap<_, _>>();
    assert_eq!(ranged_payloads, full_payloads);

    let report_findings = database.find_for_reports(&sbom, false).await.unwrap();
    let report_name = temp_dir
        .path()
        .join("alias-report")
        .to_string_lossy()
        .into_owned();
    get_txt(&report_findings, &report_name).unwrap();
    let report = std::fs::read_to_string(format!("{report_name}.txt")).unwrap();
    assert!(report.contains("Уязвима только версия 1.2.0"));
}

#[tokio::test]
#[ignore = "reads the current BDU and SBOM corpus and reports matching metrics"]
async fn reports_current_matching_corpus() {
    let temp_dir = TempDir::new("search-corpus").unwrap();
    let database_path = database_path(&temp_dir, "corpus");
    let database = BD::sqlite(&database_path).await.unwrap();
    let bdu_path = PathBuf::from("extra/vullist.xlsx");
    let sbom_path = PathBuf::from("extra/bom.json");
    let stats = database
        .update_with_stats_from_xlsx(&bdu_path)
        .await
        .unwrap();
    let sbom = sbom_path.to_string_lossy().into_owned();
    let findings = database.find(&sbom, false).await.unwrap();
    let pool = SqlitePool::connect(&format!("sqlite://{}", database_path.display()))
        .await
        .unwrap();
    let components: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sbom_components")
        .fetch_one(&pool)
        .await
        .unwrap();
    let exact_components: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT sc.id) FROM sbom_components sc WHERE EXISTS (SELECT 1 FROM bdu_version_ranges vr WHERE vr.name = sc.name)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let normalized_components: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT sc.id) FROM sbom_components sc WHERE EXISTS (SELECT 1 FROM sbom_component_aliases sa INNER JOIN bdu_name_aliases ba ON sa.normalized_candidate = ba.normalized_alias WHERE sa.component_id = sc.id)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let alias_sources: Vec<(String, i64)> = sqlx::query_as(
        "SELECT ba.source, COUNT(DISTINCT sc.id) FROM sbom_components sc INNER JOIN sbom_component_aliases sa ON sa.component_id = sc.id INNER JOIN bdu_name_aliases ba ON sa.normalized_candidate = ba.normalized_alias INNER JOIN bdu_version_ranges vr ON ba.range_id = vr.id GROUP BY ba.source ORDER BY ba.source",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let new_names: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT sc.name FROM sbom_components sc WHERE EXISTS (SELECT 1 FROM sbom_component_aliases sa INNER JOIN bdu_name_aliases ba ON sa.normalized_candidate = ba.normalized_alias INNER JOIN bdu_version_ranges vr ON ba.range_id = vr.id WHERE sa.component_id = sc.id) AND NOT EXISTS (SELECT 1 FROM bdu_version_ranges vr WHERE vr.name = sc.name) ORDER BY sc.name LIMIT 100",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let corpus_hash: String = sqlx::query_scalar("SELECT content_hash FROM sbom_documents")
        .fetch_one(&pool)
        .await
        .unwrap();

    println!(
        "corpus_hash={} components={} bdu_records={} findings={} exact_components={} normalized_components={} alias_sources={alias_sources:?} new_names={new_names:?}",
        corpus_hash,
        components,
        stats.total_records,
        findings.len(),
        exact_components,
        normalized_components
    );
}
