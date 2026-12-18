use bdu_parser::{
    bd::BD,
    storage::{DatabaseConfig, PostgresSchemaKind, Storage, classify_postgres_schema},
};
use rust_xlsxwriter::Workbook;
use sqlx::{PgPool, postgres::PgConnectOptions, postgres::PgPoolOptions};
use std::{collections::HashSet, error::Error, str::FromStr};
use streebog::{Digest, Streebog256};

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
async fn migrates_legacy_postgres_schema_in_isolated_database() -> Result<(), Box<dyn Error>> {
    let url = std::env::var("BDU_TEST_DATABASE_URL")
        .map_err(|_| "BDU_TEST_DATABASE_URL must be set when running this ignored test")?;

    let database = format!(
        "bdu_migration_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    );
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(PgConnectOptions::from_str(&url)?.database("postgres"))
        .await?;
    sqlx::query(&format!("CREATE DATABASE \"{database}\""))
        .execute(&admin)
        .await?;
    let isolated_url = database_url(&url, &database);
    let result = run_legacy_migration_checks(&isolated_url).await;
    admin.close().await;
    let cleanup = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(PgConnectOptions::from_str(&url)?.database("postgres"))
        .await?;
    sqlx::query(&format!("DROP DATABASE \"{database}\""))
        .execute(&cleanup)
        .await?;
    cleanup.close().await;
    result
}

#[tokio::test]
#[ignore = "requires a healthy PostgreSQL instance configured with BDU_TEST_DATABASE_URL"]
async fn imports_local_xlsx_into_isolated_postgres_database() -> Result<(), Box<dyn Error>> {
    let url = std::env::var("BDU_TEST_DATABASE_URL")
        .map_err(|_| "BDU_TEST_DATABASE_URL must be set when running this ignored test")?;
    let database = format!(
        "bdu_local_xlsx_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    );
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(PgConnectOptions::from_str(&url)?.database("postgres"))
        .await?;
    sqlx::query(&format!("CREATE DATABASE \"{database}\""))
        .execute(&admin)
        .await?;
    let isolated_url = database_url(&url, &database);
    let result = run_local_xlsx_update(&isolated_url).await;
    admin.close().await;

    let cleanup = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(PgConnectOptions::from_str(&url)?.database("postgres"))
        .await?;
    sqlx::query(&format!("DROP DATABASE \"{database}\""))
        .execute(&cleanup)
        .await?;
    cleanup.close().await;
    result
}

async fn run_local_xlsx_update(url: &str) -> Result<(), Box<dyn Error>> {
    let temp_dir = tempdir::TempDir::new("bdu-postgres-local-xlsx-test")?;
    let xlsx_path = temp_dir.path().join("vullist.xlsx");
    let mut workbook = Workbook::new();
    let worksheet = workbook.add_worksheet();
    worksheet.set_name("Уязвимости")?;
    worksheet.write_string(0, 0, "header")?;
    worksheet.write_string(1, 0, "header")?;
    worksheet.write_string(2, 0, "header")?;
    worksheet.write_string(3, 0, "BDU:2026-0001")?;
    worksheet.write_string(3, 4, "OpenSSL")?;
    worksheet.write_string(3, 5, "3.0.0 (OpenSSL)")?;
    worksheet.write_string(4, 0, "BDU:2026-0002")?;
    worksheet.write_string(4, 4, "backports.tarfile")?;
    worksheet.write_string(4, 5, "1.2.0 (backports.tarfile)")?;
    worksheet.write_string(5, 0, "BDU:2026-0003")?;
    worksheet.write_string(5, 3, "Acme Corp")?;
    worksheet.write_string(5, 4, "Widget")?;
    worksheet.write_string(5, 5, "1.0 (Widget)")?;
    worksheet.write_string(6, 0, "BDU:2026-0004")?;
    worksheet.write_string(6, 4, "Curl")?;
    worksheet.write_string(6, 5, "до 2.0 включительно (Curl)")?;
    workbook.save(&xlsx_path)?;

    let database = BD::from_database_url(url)
        .await
        .map_err(std::io::Error::other)?;
    let stats = database
        .update_with_stats_from_xlsx(&xlsx_path)
        .await
        .map_err(std::io::Error::other)?;
    assert_eq!(stats.new_records, 4);
    assert_eq!(stats.total_records, 4);
    drop(database);

    let pool = PgPoolOptions::new().max_connections(2).connect(url).await?;
    sqlx::query("DELETE FROM bdu_name_aliases")
        .execute(&pool)
        .await?;
    pool.close().await;

    let first = Storage::open(DatabaseConfig::Postgres {
        url: url.to_owned(),
    });
    let second = Storage::open(DatabaseConfig::Postgres {
        url: url.to_owned(),
    });
    let (first, second) = tokio::join!(first, second);
    first?;
    second?;

    let database = BD::from_database_url(url)
        .await
        .map_err(std::io::Error::other)?;
    let sbom_path = temp_dir.path().join("bom.json");
    std::fs::write(
        &sbom_path,
        serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "version": 1,
            "components": [
                {"bom-ref": "duplicate-openssl", "name": "openssl", "version": "3.0.0"},
                {"name": "openssl", "version": "3.0.0"},
                {"name": "generated-name", "version": "1.2.0", "purl": "pkg:pypi/backports.tarfile@1.2.0"},
                {"group": "Acme Corp", "name": "Widget", "version": "1.0"},
                {"name": "curl", "version": "2.0"},
                {"name": "not-openssl", "version": "3.0.0"}
            ]
        })
        .to_string(),
    )?;
    let findings = database
        .find(&sbom_path.to_string_lossy().into_owned(), false)
        .await
        .map_err(std::io::Error::other)?;
    let finding_ids = findings
        .iter()
        .map(|finding| finding.vuln.id.clone())
        .collect::<HashSet<_>>();
    assert_eq!(findings.len(), 5);
    assert_eq!(
        finding_ids,
        HashSet::from([
            "BDU:2026-0001".to_string(),
            "BDU:2026-0002".to_string(),
            "BDU:2026-0003".to_string(),
            "BDU:2026-0004".to_string(),
        ])
    );
    drop(database);

    let pool = PgPoolOptions::new().max_connections(2).connect(url).await?;
    let vulnerabilities: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM bdu_vulnerabilities")
        .fetch_one(&pool)
        .await?;
    let ranges: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM bdu_version_ranges")
        .fetch_one(&pool)
        .await?;
    let aliases: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM bdu_name_aliases")
        .fetch_one(&pool)
        .await?;
    assert_eq!(vulnerabilities, 4);
    assert_eq!(ranges, 4);
    let aliased_ranges: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT range_id) FROM bdu_name_aliases WHERE range_id IS NOT NULL",
    )
    .fetch_one(&pool)
    .await?;
    assert_eq!(aliased_ranges, 4);
    assert!(aliases >= 4);
    pool.close().await;
    Ok(())
}

async fn run_legacy_migration_checks(url: &str) -> Result<(), Box<dyn Error>> {
    let pool = PgPoolOptions::new().max_connections(2).connect(url).await?;
    create_legacy_schema(&pool).await?;
    assert_count(&pool, "components", 1).await?;
    pool.close().await;

    let storage = Storage::open(DatabaseConfig::Postgres {
        url: url.to_owned(),
    })
    .await?;
    if storage.sbom_document_count().await? != 1 {
        return Err("legacy SBOM was not migrated".into());
    }
    drop(storage);

    let pool = PgPoolOptions::new().max_connections(2).connect(url).await?;
    assert_count(&pool, "bdu_vulnerabilities", 1).await?;
    assert_count(&pool, "bdu_version_ranges", 1).await?;
    assert_count(&pool, "sbom_documents", 1).await?;
    assert_count(&pool, "bdu_sbom_components", 1).await?;
    let (vulnerability_id, vulnerability_raw): (String, String) =
        sqlx::query_as("SELECT id, raw_json FROM bdu_vulnerabilities")
            .fetch_one(&pool)
            .await?;
    if vulnerability_id != "CVE-TEST-1"
        || serde_json::from_str::<serde_json::Value>(&vulnerability_raw)?
            != serde_json::json!({"id":"CVE-TEST-1","nameVuln":"Test vulnerability","versions":[{"name":"demo","from":"1.0.0","to":"2.0.0","inclusive":true}],"cwe":{}})
    {
        return Err("migrated vulnerability values are incorrect".into());
    }
    let (range_bdu_id, range_name, from, to, only, inclusive): (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
    ) = sqlx::query_as(
        "SELECT bdu_id, name, from_version, to_version, only_version, inclusive FROM bdu_version_ranges",
    )
    .fetch_one(&pool)
    .await?;
    if (range_bdu_id, range_name, from, to, only, inclusive)
        != (
            "CVE-TEST-1".to_owned(),
            "demo".to_owned(),
            Some("1.0.0".to_owned()),
            Some("2.0.0".to_owned()),
            Some("1.5.0".to_owned()),
            true,
        )
    {
        return Err("migrated version range values are incorrect".into());
    }
    let range_aliases: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM bdu_name_aliases WHERE range_id IS NOT NULL")
            .fetch_one(&pool)
            .await?;
    if range_aliases != 1 {
        return Err("migrated BDU ranges did not receive range-scoped aliases".into());
    }
    let (document_id, content_hash, spec_version, source_bytes): (i64, String, String, Vec<u8>) =
        sqlx::query_as("SELECT id, content_hash, spec_version, source_bytes FROM sbom_documents")
            .fetch_one(&pool)
            .await?;
    if content_hash != streebog_hash(LEGACY_SOURCE.as_bytes())
        || spec_version != "1.5"
        || source_bytes != LEGACY_SOURCE.as_bytes()
    {
        return Err("migrated SBOM document values are incorrect".into());
    }
    let (component_document_id, component_name, component_version, component_purl, component_raw): (
        i64,
        String,
        Option<String>,
        Option<String>,
        String,
    ) = sqlx::query_as(
        "SELECT document_id, name, version, purl, raw_json FROM bdu_sbom_components",
    )
    .fetch_one(&pool)
    .await?;
    if (
        component_document_id,
        component_name,
        component_version,
        component_purl,
    ) != (
        document_id,
        "demo".to_owned(),
        Some("1.0.0".to_owned()),
        Some("pkg:generic/demo@1.0.0".to_owned()),
    ) || serde_json::from_str::<serde_json::Value>(&component_raw)?
        != serde_json::json!({"bom_ref":"pkg:generic/demo@1.0.0","group":null,"name":"demo","version":"1.0.0","purl":"pkg:generic/demo@1.0.0","raw":{"bom-ref":"pkg:generic/demo@1.0.0","name":"demo","version":"1.0.0","purl":"pkg:generic/demo@1.0.0"}})
    {
        return Err("migrated SBOM component values are incorrect".into());
    }
    for table in ["BDU", "components", "SBOM_raw", "sbom_components"] {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1)",
        )
        .bind(table)
        .fetch_one(&pool)
        .await?;
        if !exists {
            return Err(format!("legacy table {table} was removed").into());
        }
    }
    pool.close().await;

    let reopened = Storage::open(DatabaseConfig::Postgres {
        url: url.to_owned(),
    })
    .await?;
    if reopened.sbom_document_count().await? != 1 {
        return Err("reopening duplicated migrated SBOM data".into());
    }
    drop(reopened);
    let pool = PgPoolOptions::new().max_connections(2).connect(url).await?;
    assert_count(&pool, "bdu_vulnerabilities", 1).await?;
    assert_count(&pool, "bdu_version_ranges", 1).await?;
    assert_count(&pool, "sbom_documents", 1).await?;
    assert_count(&pool, "bdu_sbom_components", 1).await?;
    pool.close().await;

    let temp_dir = tempdir::TempDir::new("bdu-postgres-legacy-match")?;
    let sbom_path = temp_dir.path().join("bom.json");
    let normalized_match_source = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{"name": "Demo", "version": "1.5.0"}]
    });
    std::fs::write(&sbom_path, normalized_match_source.to_string())?;
    let database = BD::from_database_url(url)
        .await
        .map_err(std::io::Error::other)?;
    let findings = database
        .find(&sbom_path.to_string_lossy().into_owned(), false)
        .await
        .map_err(std::io::Error::other)?;
    if findings.len() != 1 || findings[0].vuln.id != "CVE-TEST-1" {
        return Err("migrated normalized aliases did not match the legacy SBOM".into());
    }
    drop(database);
    Ok(())
}

async fn create_legacy_schema(pool: &PgPool) -> Result<(), Box<dyn Error>> {
    let statements = [
        r#"CREATE TABLE "BDU" (id TEXT PRIMARY KEY, "raw" JSONB)"#,
        r#"CREATE TABLE components (name TEXT, "from" TEXT, "to" TEXT, "only" TEXT, inclusive BOOLEAN, from_major INTEGER, from_minor INTEGER, from_patch INTEGER, to_major INTEGER, to_minor INTEGER, to_patch INTEGER, id_bdu TEXT)"#,
        r#"CREATE TABLE "SBOM_raw" (id SERIAL PRIMARY KEY, sbom TEXT NOT NULL)"#,
        r#"CREATE TABLE sbom_components ("SBOM_raw" INTEGER, name TEXT, version TEXT, "raw" JSONB)"#,
    ];
    for statement in statements {
        sqlx::query(statement).execute(pool).await?;
    }
    let bdu = serde_json::json!({"id":"CVE-TEST-1","nameVuln":"Test vulnerability","versions":[{"name":"demo","from":"1.0.0","to":"2.0.0","inclusive":true}],"cwe":{}});
    sqlx::query(r#"INSERT INTO "BDU" (id, "raw") VALUES ($1, $2)"#)
        .bind("CVE-TEST-1")
        .bind(bdu)
        .execute(pool)
        .await?;
    sqlx::query("INSERT INTO components (name, \"from\", \"to\", \"only\", inclusive, from_major, from_minor, from_patch, to_major, to_minor, to_patch, id_bdu) VALUES ($1, $2, $3, $4, $5, 1, 0, 0, 2, 0, 0, $6)")
        .bind("demo")
        .bind("1.0.0")
        .bind("2.0.0")
        .bind("1.5.0")
        .bind(true)
        .bind("CVE-TEST-1")
        .execute(pool)
        .await?;
    let source = LEGACY_SOURCE;
    let document_id: i32 =
        sqlx::query_scalar("INSERT INTO \"SBOM_raw\" (sbom) VALUES ($1) RETURNING id")
            .bind(source)
            .fetch_one(pool)
            .await?;
    sqlx::query(r#"INSERT INTO sbom_components ("SBOM_raw", name, version, "raw") VALUES ($1, $2, $3, $4)"#)
        .bind(document_id)
        .bind("demo")
        .bind("1.0.0")
        .bind(serde_json::json!({"bom-ref":"pkg:generic/demo@1.0.0","name":"demo","version":"1.0.0","purl":"pkg:generic/demo@1.0.0"}))
        .execute(pool)
        .await?;
    Ok(())
}

const LEGACY_SOURCE: &str = r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"bom-ref":"pkg:generic/demo@1.0.0","name":"demo","version":"1.0.0","purl":"pkg:generic/demo@1.0.0"}]}"#;

async fn assert_count(pool: &PgPool, table: &str, expected: i64) -> Result<(), Box<dyn Error>> {
    let query = format!("SELECT COUNT(*) FROM {table}");
    let actual: i64 = sqlx::query_scalar(&query).fetch_one(pool).await?;
    if actual != expected {
        return Err(format!("{table} has {actual} rows, expected {expected}").into());
    }
    Ok(())
}

fn database_url(url: &str, database: &str) -> String {
    let (without_query, query) = url.split_once('?').unwrap_or((url, ""));
    let slash = without_query.rfind('/').expect("database URL has a path");
    let mut result = format!("{}/{}", &without_query[..slash], database);
    if !query.is_empty() {
        result.push('?');
        result.push_str(query);
    }
    result
}

fn streebog_hash(input: &[u8]) -> String {
    let mut hasher = Streebog256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}
