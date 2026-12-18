use std::path::PathBuf;

use bdu_parser::cyclonedx::{BomComponent, BomFormat, ParsedBom, SpecVersion};
use bdu_parser::storage::{DatabaseConfig, Storage};
use serde_json::json;

fn storage_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!("bdu-storage-{label}-{}.sqlite", std::process::id()))
}

fn sample_bom() -> ParsedBom {
    ParsedBom {
        format: BomFormat::Json,
        spec_version: SpecVersion::V1_7,
        components: vec![BomComponent {
            bom_ref: Some("pkg:generic/openssl@3.0.0".to_string()),
            group: None,
            name: "openssl".to_string(),
            version: Some("3.0.0".to_string()),
            purl: Some("pkg:generic/openssl@3.0.0".to_string()),
            raw: json!({"name": "openssl", "version": "3.0.0"}),
        }],
        document: json!({"bomFormat": "CycloneDX", "specVersion": "1.7"}),
    }
}

#[tokio::test]
async fn sqlite_stores_and_reuses_sbom_by_streebog_hash() {
    let path = storage_path("cache");
    let _ = std::fs::remove_file(&path);
    let storage = Storage::open(DatabaseConfig::Sqlite { path: path.clone() })
        .await
        .unwrap();

    let first = storage
        .save_sbom(b"same-sbom", &sample_bom())
        .await
        .unwrap();
    let second = storage
        .save_sbom(b"same-sbom", &sample_bom())
        .await
        .unwrap();

    assert!(!first.cached);
    assert!(second.cached);
    assert_eq!(first.id, second.id);
    assert_eq!(first.hash, second.hash);
    assert_eq!(second.components[0].name, "openssl");
    assert_eq!(storage.sbom_document_count().await.unwrap(), 1);

    drop(storage);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn sqlite_creates_matching_alias_tables_and_indexes() {
    let path = storage_path("matching-alias-schema");
    let _ = std::fs::remove_file(&path);
    let storage = Storage::open(DatabaseConfig::Sqlite { path: path.clone() })
        .await
        .unwrap();
    drop(storage);

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    for table in ["bdu_name_aliases", "sbom_component_aliases"] {
        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
        )
        .bind(table)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(exists, 1, "missing alias table {table}");
    }

    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE '%normalized%'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(indexes.len() >= 2, "normalized alias indexes are missing");

    drop(pool);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn sqlite_distinguishes_different_source_bytes_with_the_same_bom() {
    let path = storage_path("hash");
    let _ = std::fs::remove_file(&path);
    let storage = Storage::open(DatabaseConfig::Sqlite { path: path.clone() })
        .await
        .unwrap();

    let first = storage.save_sbom(b"source-a", &sample_bom()).await.unwrap();
    let second = storage.save_sbom(b"source-b", &sample_bom()).await.unwrap();

    assert!(!first.cached);
    assert!(!second.cached);
    assert_ne!(first.hash, second.hash);
    assert_eq!(storage.sbom_document_count().await.unwrap(), 2);

    drop(storage);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn sqlite_rolls_back_document_when_component_insert_fails() {
    let path = storage_path("rollback");
    let _ = std::fs::remove_file(&path);
    let storage = Storage::open(DatabaseConfig::Sqlite { path: path.clone() })
        .await
        .unwrap();
    let mut bom = sample_bom();
    bom.components.push(bom.components[0].clone());

    assert!(storage.save_sbom(b"rollback-sbom", &bom).await.is_err());
    assert_eq!(storage.sbom_document_count().await.unwrap(), 0);

    drop(storage);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn sqlite_treats_malicious_component_and_bdu_names_as_values() {
    let path = storage_path("names");
    let _ = std::fs::remove_file(&path);
    let storage = Storage::open(DatabaseConfig::Sqlite { path: path.clone() })
        .await
        .unwrap();
    let malicious_name = "openssl'); DROP TABLE bdu_vulnerabilities; --";
    let mut bom = sample_bom();
    bom.components[0].name = malicious_name.to_string();
    bom.components[0].raw = json!({"name": malicious_name});
    let saved = storage
        .save_sbom(b"malicious-name-sbom", &bom)
        .await
        .unwrap();

    assert_eq!(saved.components[0].name, malicious_name);
    assert_eq!(storage.sbom_document_count().await.unwrap(), 1);
    drop(storage);
    let _ = std::fs::remove_file(path);
}
