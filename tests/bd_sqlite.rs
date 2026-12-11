use std::path::PathBuf;

use bdu_parser::bd::BD;

#[tokio::test]
async fn bd_sqlite_scans_without_modifying_the_source_sbom() {
    let suffix = format!("{}-{}", std::process::id(), "bd-sqlite");
    let database_path = std::env::temp_dir().join(format!("{suffix}.sqlite"));
    let sbom_path: PathBuf = std::env::temp_dir().join(format!("{suffix}.json"));
    let input = br#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{"type": "library", "name": "openssl"}]
    }"#;
    let _ = std::fs::remove_file(&database_path);
    std::fs::write(&sbom_path, input).unwrap();

    let before = std::fs::read(&sbom_path).unwrap();
    let database = BD::sqlite(&database_path).await.unwrap();
    let bugs = database
        .find(&sbom_path.to_string_lossy().into_owned(), false)
        .await
        .unwrap();

    assert!(bugs.is_empty());
    assert_eq!(std::fs::read(&sbom_path).unwrap(), before);

    drop(database);
    let _ = std::fs::remove_file(database_path);
    let _ = std::fs::remove_file(sbom_path);
}
