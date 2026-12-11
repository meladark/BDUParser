use std::path::PathBuf;

use sqlx::{FromRow, SqlitePool, sqlite::SqlitePoolOptions};

use crate::cyclonedx::{BomComponent, ParsedBom, SpecVersion};

use super::{StorageError, StoredSbom, streebog256_hex};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");

#[derive(Clone)]
pub struct SqliteStorage {
    pool: SqlitePool,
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

impl SqliteStorage {
    pub async fn open(path: PathBuf) -> Result<Self, StorageError> {
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        MIGRATOR.run(&pool).await?;
        Ok(Self { pool })
    }

    pub async fn save_sbom(
        &self,
        source_bytes: &[u8],
        parsed: &ParsedBom,
    ) -> Result<StoredSbom, StorageError> {
        let hash = streebog256_hex(source_bytes);
        if let Some(existing) = sqlx::query_as::<_, (i64, String)>(
            &"SELECT id, spec_version FROM sbom_documents WHERE content_hash = ?",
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
        let result = sqlx::query(
            "INSERT INTO sbom_documents (content_hash, spec_version, source_bytes, normalized_json) VALUES (?, ?, ?, ?)",
        )
        .bind(&hash)
        .bind(parsed.spec_version.to_string())
        .bind(source_bytes)
        .bind(normalized_json)
        .execute(&mut *transaction)
        .await?;
        let document_id = result.last_insert_rowid();

        for component in &parsed.components {
            sqlx::query(
                "INSERT INTO sbom_components (document_id, bom_ref, group_name, name, version, purl, raw_json, major, minor, patch) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
        let (count,) = sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM sbom_documents")
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }

    async fn load_components(&self, document_id: i64) -> Result<Vec<BomComponent>, StorageError> {
        let rows = sqlx::query_as::<_, ComponentRow>(
            "SELECT bom_ref, group_name, name, version, purl, raw_json FROM sbom_components WHERE document_id = ? ORDER BY id",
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

fn version_part(version: Option<&str>, index: usize) -> i64 {
    version
        .and_then(|value| value.split(['.', '-', '+']).nth(index))
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or_default()
}
