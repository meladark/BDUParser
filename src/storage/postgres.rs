use log::warn;
use sqlx::{FromRow, PgPool, Row, postgres::PgPoolOptions};

use crate::{
    bdu::Component as BduComponent,
    cyclonedx::{BomComponent, ParsedBom, SpecVersion},
};

use super::{BduUpdateStats, StorageError, StoredBug, StoredSbom, streebog256_hex};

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
        let columns = sqlx::query(
            "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'public'",
        )
        .fetch_all(&pool)
        .await?;
        let has_intermediate_components = columns.iter().any(|row| {
            row.try_get::<String, _>("table_name").ok().as_deref() == Some("sbom_components")
                && row.try_get::<String, _>("column_name").ok().as_deref() == Some("document_id")
        });
        let has_legacy_components = columns.iter().any(|row| {
            row.try_get::<String, _>("table_name").ok().as_deref() == Some("sbom_components")
                && row.try_get::<String, _>("column_name").ok().as_deref() == Some("SBOM_raw")
        });
        let has_legacy_tables = tables
            .iter()
            .any(|table| matches!(table.as_str(), "BDU" | "components" | "SBOM_raw"))
            || has_legacy_components;
        MIGRATOR.run(&pool).await?;
        if has_intermediate_components {
            super::postgres_migration::migrate_intermediate(&pool).await?;
        }
        if has_legacy_tables {
            if let Err(error) =
                super::postgres_migration::migrate_legacy(&pool, has_legacy_components).await
            {
                let message = error.to_string();
                if message.contains("could not open file") {
                    warn!(
                        "Legacy PostgreSQL data is unavailable; continuing with normalized storage: {}",
                        message
                    );
                } else {
                    return Err(error);
                }
            }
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
        let document_id: i64 = match sqlx::query_scalar(
            "INSERT INTO sbom_documents (content_hash, spec_version, source_bytes, normalized_json) VALUES ($1, $2, $3, $4) ON CONFLICT (content_hash) DO NOTHING RETURNING id",
        )
        .bind(&hash)
        .bind(parsed.spec_version.to_string())
        .bind(source_bytes)
        .bind(normalized_json)
        .fetch_one(&mut *transaction)
        .await
        {
            Ok(document_id) => document_id,
            Err(sqlx::Error::RowNotFound) => {
                transaction.commit().await?;
                let existing = sqlx::query_as::<_, (i64, String)>(
                    "SELECT id, spec_version FROM sbom_documents WHERE content_hash = $1",
                )
                .bind(&hash)
                .fetch_one(&self.pool)
                .await?;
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
            Err(error) => return Err(error.into()),
        };
        for component in &parsed.components {
            sqlx::query(
            "INSERT INTO bdu_sbom_components (document_id, bom_ref, group_name, name, version, purl, raw_json, major, minor, patch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(document_id)
            .bind(&component.bom_ref)
            .bind(&component.group)
            .bind(&component.name)
            .bind(&component.version)
            .bind(&component.purl)
            .bind(serde_json::to_string(component)?)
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

    pub(crate) async fn upsert_bdu(&self, records: &[BduComponent]) -> Result<usize, StorageError> {
        Ok(self.upsert_bdu_with_stats(records).await?.new_records)
    }

    pub(crate) async fn upsert_bdu_with_stats(
        &self,
        records: &[BduComponent],
    ) -> Result<BduUpdateStats, StorageError> {
        let mut transaction = self.pool.begin().await?;
        let mut stats = BduUpdateStats {
            new_records: 0,
            updated_records: 0,
            unchanged_records: 0,
            total_records: records.len(),
        };

        for record in records {
            let payload = serde_json::to_string(record)?;
            let existing = sqlx::query_scalar::<_, String>(
                "SELECT raw_json FROM bdu_vulnerabilities WHERE id = $1",
            )
            .bind(&record.id)
            .fetch_optional(&mut *transaction)
            .await?;

            if existing.as_deref() == Some(payload.as_str()) {
                stats.unchanged_records += 1;
                continue;
            }

            if existing.is_some() {
                stats.updated_records += 1;
                sqlx::query("UPDATE bdu_vulnerabilities SET raw_json = $1 WHERE id = $2")
                    .bind(&payload)
                    .bind(&record.id)
                    .execute(&mut *transaction)
                    .await?;
            } else {
                stats.new_records += 1;
                sqlx::query("INSERT INTO bdu_vulnerabilities (id, raw_json) VALUES ($1, $2)")
                    .bind(&record.id)
                    .bind(&payload)
                    .execute(&mut *transaction)
                    .await?;
            }

            sqlx::query("DELETE FROM bdu_version_ranges WHERE bdu_id = $1")
                .bind(&record.id)
                .execute(&mut *transaction)
                .await?;
            if record.versions.is_empty() {
                if let Some(names) = &record.name {
                    for name in names {
                        insert_range(&mut transaction, &record.id, name, None, None, None, false)
                            .await?;
                    }
                }
            } else {
                for version in &record.versions {
                    insert_range(
                        &mut transaction,
                        &record.id,
                        &version.name,
                        version.from.as_deref(),
                        version.to.as_deref(),
                        version.only.as_deref(),
                        version.inclusive,
                    )
                    .await?;
                }
            }
        }

        transaction.commit().await?;
        Ok(stats)
    }

    pub(crate) async fn find_bugs(
        &self,
        document_id: i64,
        full: bool,
    ) -> Result<Vec<StoredBug>, StorageError> {
        let query = if full {
            "SELECT sc.raw_json, bv.raw_json FROM bdu_sbom_components sc INNER JOIN bdu_version_ranges vr ON sc.name = vr.name INNER JOIN bdu_vulnerabilities bv ON vr.bdu_id = bv.id WHERE sc.document_id = $1 ORDER BY sc.name, sc.version"
        } else {
            "SELECT sc.raw_json, bv.raw_json FROM bdu_sbom_components sc INNER JOIN bdu_version_ranges vr ON sc.name = vr.name INNER JOIN bdu_vulnerabilities bv ON vr.bdu_id = bv.id WHERE sc.document_id = $1 AND (sc.version = vr.only_version OR (vr.only_version IS NULL AND (vr.from_version IS NULL OR sc.major > vr.from_major OR (sc.major = vr.from_major AND sc.minor > vr.from_minor) OR (sc.major = vr.from_major AND sc.minor = vr.from_minor AND sc.patch >= vr.from_patch)) AND (vr.to_version IS NULL OR (vr.inclusive = TRUE AND (sc.major < vr.to_major OR (sc.major = vr.to_major AND sc.minor < vr.to_minor) OR (sc.major = vr.to_major AND sc.minor = vr.to_minor AND sc.patch <= vr.to_patch))) OR (vr.inclusive = FALSE AND (sc.major < vr.to_major OR (sc.major = vr.to_major AND sc.minor < vr.to_minor) OR (sc.major = vr.to_major AND sc.minor = vr.to_minor AND sc.patch < vr.to_patch)))))) ORDER BY sc.name, sc.version"
        };
        let rows = sqlx::query_as::<_, (String, String)>(query)
            .bind(document_id)
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter()
            .map(|(component, vulnerability)| {
                Ok(StoredBug {
                    component: serde_json::from_str(&component)?,
                    vuln: serde_json::from_str(&vulnerability)?,
                })
            })
            .collect()
    }

    async fn load_components(&self, document_id: i64) -> Result<Vec<BomComponent>, StorageError> {
        let rows = sqlx::query_as::<_, ComponentRow>(
            "SELECT bom_ref, group_name, name, version, purl, raw_json FROM bdu_sbom_components WHERE document_id = $1 ORDER BY id",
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

async fn insert_range(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    bdu_id: &str,
    name: &str,
    from: Option<&str>,
    to: Option<&str>,
    only: Option<&str>,
    inclusive: bool,
) -> Result<(), StorageError> {
    sqlx::query(
        "INSERT INTO bdu_version_ranges (bdu_id, name, from_version, to_version, only_version, inclusive, from_major, from_minor, from_patch, to_major, to_minor, to_patch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(bdu_id)
    .bind(name)
    .bind(from)
    .bind(to)
    .bind(only)
    .bind(inclusive)
    .bind(version_part(from, 0))
    .bind(version_part(from, 1))
    .bind(version_part(from, 2))
    .bind(version_part(to, 0))
    .bind(version_part(to, 1))
    .bind(version_part(to, 2))
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

fn version_part(version: Option<&str>, index: usize) -> i32 {
    version
        .and_then(|value| value.split(['.', '-', '+']).nth(index))
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or_default()
}
