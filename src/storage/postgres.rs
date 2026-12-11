use sqlx::{FromRow, PgPool, postgres::PgPoolOptions};

use crate::cyclonedx::{BomComponent, ParsedBom, SpecVersion};

use super::{StorageError, StoredSbom, streebog256_hex};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/postgres");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostgresSchemaKind {
    New,
    Legacy,
    Empty,
}

pub fn classify_postgres_schema<'a, I>(tables: I) -> PostgresSchemaKind
where
    I: IntoIterator<Item = &'a str>,
{
    let mut has_new = false;
    let mut has_legacy = false;
    for table in tables {
        has_new |= table == "bdu_vulnerabilities";
        has_legacy |= matches!(table, "BDU" | "components" | "SBOM_raw" | "sbom_components");
    }
    if has_new {
        PostgresSchemaKind::New
    } else if has_legacy {
        PostgresSchemaKind::Legacy
    } else {
        PostgresSchemaKind::Empty
    }
}

#[derive(Clone)]
pub struct PostgresStorage {
    pool: PgPool,
}

#[derive(Debug, FromRow)]
struct ComponentRow {
    bom_ref: Option<String>,
    group_name: Option<String>,
    name: String,
    version: Option<String>,
    purl: Option<String>,
    raw_json: String,
}

impl PostgresStorage {
    pub async fn open(url: String) -> Result<Self, StorageError> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(&url)
            .await?;
        let tables = sqlx::query_scalar::<_, String>(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
        )
        .fetch_all(&pool)
        .await?;
        let kind = classify_postgres_schema(tables.iter().map(String::as_str));
        MIGRATOR.run(&pool).await?;
        if kind == PostgresSchemaKind::Legacy {
            super::postgres_migration::migrate_legacy(&pool).await?;
        }
        Ok(Self { pool })
    }

    pub async fn save_sbom(
        &self,
        source_bytes: &[u8],
        parsed: &ParsedBom,
    ) -> Result<StoredSbom, StorageError> {
        let hash = streebog256_hex(source_bytes);
        if let Some(existing) = sqlx::query_as::<_, (i64, String)>(
            "SELECT id, spec_version FROM sbom_documents WHERE content_hash = $1",
        )
        .bind(&hash)
        .fetch_optional(&self.pool)
        .await?
        {
            let components = self.load_components(existing.0).await?;
            let spec_version = existing
                .1
                .parse::<SpecVersion>()
                .map_err(|error| StorageError::InvalidSpecVersion(error.to_string()))?;
            return Ok(StoredSbom {
                id: existing.0,
                hash,
                spec_version,
                components,
                cached: true,
            });
        }

        let normalized_json = serde_json::to_string(parsed)?;
        let mut transaction = self.pool.begin().await?;
        let document_id: i64 = sqlx::query_scalar(
            "INSERT INTO sbom_documents (content_hash, spec_version, source_bytes, normalized_json) VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(&hash)
        .bind(parsed.spec_version.to_string())
        .bind(source_bytes)
        .bind(normalized_json)
        .fetch_one(&mut *transaction)
        .await?;
        for component in &parsed.components {
            sqlx::query(
                "INSERT INTO sbom_components (document_id, bom_ref, group_name, name, version, purl, raw_json, major, minor, patch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(document_id)
            .bind(&component.bom_ref)
            .bind(&component.group)
            .bind(&component.name)
            .bind(&component.version)
            .bind(&component.purl)
            .bind(serde_json::to_string(&component.raw)?)
            .bind(version_part(component.version.as_deref(), 0))
            .bind(version_part(component.version.as_deref(), 1))
            .bind(version_part(component.version.as_deref(), 2))
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        Ok(StoredSbom {
            id: document_id,
            hash,
            spec_version: parsed.spec_version,
            components: parsed.components.clone(),
            cached: false,
        })
    }

    pub async fn sbom_document_count(&self) -> Result<i64, StorageError> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM sbom_documents")
            .fetch_one(&self.pool)
            .await?)
    }

    async fn load_components(&self, document_id: i64) -> Result<Vec<BomComponent>, StorageError> {
        let rows = sqlx::query_as::<_, ComponentRow>(
            "SELECT bom_ref, group_name, name, version, purl, raw_json FROM sbom_components WHERE document_id = $1 ORDER BY id",
        )
        .bind(document_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(BomComponent {
                    bom_ref: row.bom_ref,
                    group: row.group_name,
                    name: row.name,
                    version: row.version,
                    purl: row.purl,
                    raw: serde_json::from_str(&row.raw_json)?,
                })
            })
            .collect()
    }
}

fn version_part(version: Option<&str>, index: usize) -> i32 {
    version
        .and_then(|value| value.split(['.', '-', '+']).nth(index))
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or_default()
}
