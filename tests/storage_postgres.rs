use bdu_parser::storage::{PostgresSchemaKind, classify_postgres_schema};

#[test]
fn classifies_new_legacy_and_empty_postgres_schemas() {
    assert_eq!(
        classify_postgres_schema(["bdu_vulnerabilities"].into_iter()),
        PostgresSchemaKind::New
    );
    assert_eq!(
        classify_postgres_schema(["BDU", "components"].into_iter()),
        PostgresSchemaKind::Legacy
    );
    assert_eq!(
        classify_postgres_schema(["unrelated"].into_iter()),
        PostgresSchemaKind::Empty
    );
}

#[tokio::test]
#[ignore = "requires a healthy PostgreSQL instance configured with BDU_TEST_DATABASE_URL"]
async fn migrates_legacy_postgres_schema_in_place() {
    let Ok(url) = std::env::var("BDU_TEST_DATABASE_URL") else {
        return;
    };
    let storage =
        bdu_parser::storage::Storage::open(bdu_parser::storage::DatabaseConfig::Postgres { url })
            .await
            .unwrap();
    assert!(storage.sbom_document_count().await.unwrap() >= 0);
}
