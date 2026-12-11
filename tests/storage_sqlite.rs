use std::path::PathBuf;

use bdu_parser::cyclonedx::{BomComponent, BomFormat, ParsedBom, SpecVersion};
use bdu_parser::storage::{DatabaseConfig, Storage};
use serde_json::json;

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
    let path = PathBuf::from(format!(
        "{}/bdu-storage-test.sqlite",
        std::env::temp_dir().display()
    ));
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
async fn sqlite_rolls_back_document_when_component_insert_fails() {
    let path = PathBuf::from(format!(
        "{}/bdu-storage-rollback-test.sqlite",
        std::env::temp_dir().display()
    ));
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
