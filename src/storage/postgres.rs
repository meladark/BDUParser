use std::collections::{HashMap, HashSet};

use log::warn;
use sqlx::{FromRow, PgPool, Postgres, QueryBuilder, Row, postgres::PgPoolOptions};

use crate::{
    bdu::Component as BduComponent,
    cyclonedx::{BomComponent, ParsedBom, SpecVersion},
    matching::{bdu_range_candidates, sbom_name_candidates, version_matches},
};

use super::{BduUpdateStats, StorageError, StoredBug, StoredSbom, streebog256_hex};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/postgres");
const BDU_ALIAS_BACKFILL_LOCK_KEY: i64 = 0x4244_5541_4C49_4153;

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
    id: i64,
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
        if has_legacy_tables
            && let Err(error) =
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
        rebuild_missing_bdu_aliases(&pool).await?;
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
            self.ensure_sbom_aliases(existing.0).await?;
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
                self.ensure_sbom_aliases(existing.0).await?;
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
            let component_id: i64 = sqlx::query_scalar(
            "INSERT INTO bdu_sbom_components (document_id, bom_ref, group_name, name, version, purl, raw_json, major, minor, patch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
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
            .fetch_one(&mut *transaction)
            .await?;
            insert_sbom_aliases(&mut transaction, component_id, component).await?;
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

    #[allow(dead_code)]
    pub(crate) async fn upsert_bdu(&self, records: &[BduComponent]) -> Result<usize, StorageError> {
        Ok(self.upsert_bdu_with_stats(records).await?.new_records)
    }

    pub(crate) async fn upsert_bdu_with_stats(
        &self,
        records: &[BduComponent],
    ) -> Result<BduUpdateStats, StorageError> {
        let mut transaction = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(BDU_ALIAS_BACKFILL_LOCK_KEY)
            .execute(&mut *transaction)
            .await?;
        let existing_alias_ids = sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT bdu_id FROM bdu_name_aliases WHERE range_id IS NOT NULL",
        )
        .fetch_all(&mut *transaction)
        .await?
        .into_iter()
        .collect::<HashSet<_>>();
        let mut alias_records = Vec::new();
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
                if !existing_alias_ids.contains(&record.id) {
                    alias_records.push(record.clone());
                }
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
            alias_records.push(record.clone());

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

        rebuild_bdu_aliases_for_records(&mut transaction, &alias_records).await?;

        transaction.commit().await?;
        Ok(stats)
    }

    pub(crate) async fn find_bugs(
        &self,
        document_id: i64,
        full: bool,
    ) -> Result<Vec<StoredBug>, StorageError> {
        let query = "SELECT sc.id, sc.raw_json, bv.id, bv.raw_json, sc.version, vr.name, vr.from_version, vr.to_version, vr.only_version, vr.inclusive FROM bdu_sbom_components sc INNER JOIN bdu_version_ranges vr ON (sc.name = vr.name OR EXISTS (SELECT 1 FROM bdu_sbom_component_aliases sa INNER JOIN bdu_name_aliases ba ON sa.normalized_candidate = ba.normalized_alias WHERE sa.component_id = sc.id AND ba.range_id = vr.id)) INNER JOIN bdu_vulnerabilities bv ON vr.bdu_id = bv.id WHERE sc.document_id = $1 ORDER BY sc.name, sc.version";
        let rows = sqlx::query_as::<
            _,
            (
                i64,
                String,
                String,
                String,
                Option<String>,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                bool,
            ),
        >(query)
        .bind(document_id)
        .fetch_all(&self.pool)
        .await?;
        let mut seen = HashSet::new();
        rows.into_iter()
            .filter_map(
                |(
                    component_id,
                    component,
                    vulnerability_id,
                    vulnerability,
                    version,
                    range_name,
                    from,
                    to,
                    only,
                    inclusive,
                )| {
                    if full
                        || version_matches(
                            version.as_deref(),
                            from.as_deref(),
                            to.as_deref(),
                            only.as_deref(),
                            inclusive,
                        )
                    {
                        if !seen.insert((component_id, vulnerability_id)) {
                            return None;
                        }
                        Some((|| {
                            Ok(StoredBug {
                                component: serde_json::from_str(&component)?,
                                vuln: serde_json::from_str(&vulnerability)?,
                                matched_range: crate::bdu::Version {
                                    from,
                                    to,
                                    only,
                                    inclusive,
                                    name: range_name,
                                },
                            })
                        })())
                    } else {
                        None
                    }
                },
            )
            .collect()
    }

    async fn load_components(&self, document_id: i64) -> Result<Vec<BomComponent>, StorageError> {
        let rows = sqlx::query_as::<_, ComponentRow>(
            "SELECT id, bom_ref, group_name, name, version, purl, raw_json FROM bdu_sbom_components WHERE document_id = $1 ORDER BY id",
        )
        .bind(document_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(component_from_row).collect()
    }

    async fn ensure_sbom_aliases(&self, document_id: i64) -> Result<(), StorageError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM bdu_sbom_component_aliases WHERE component_id IN (SELECT id FROM bdu_sbom_components WHERE document_id = $1)",
        )
        .bind(document_id)
        .fetch_one(&self.pool)
        .await?;
        if count > 0 {
            return Ok(());
        }

        let rows = sqlx::query_as::<_, ComponentRow>(
            "SELECT id, bom_ref, group_name, name, version, purl, raw_json FROM bdu_sbom_components WHERE document_id = $1 ORDER BY id",
        )
        .bind(document_id)
        .fetch_all(&self.pool)
        .await?;
        let mut transaction = self.pool.begin().await?;
        for row in rows {
            let component_id = row.id;
            let component = component_from_row(row)?;
            insert_sbom_aliases(&mut transaction, component_id, &component).await?;
        }
        transaction.commit().await?;
        Ok(())
    }
}

fn component_from_row(row: ComponentRow) -> Result<BomComponent, StorageError> {
    Ok(BomComponent {
        bom_ref: row.bom_ref,
        group: row.group_name,
        name: row.name,
        version: row.version,
        purl: row.purl,
        raw: serde_json::from_str(&row.raw_json)?,
    })
}

async fn insert_sbom_aliases(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    component_id: i64,
    component: &BomComponent,
) -> Result<(), StorageError> {
    let candidates = sbom_name_candidates(component);
    if candidates.is_empty() {
        return Ok(());
    }
    let mut query = QueryBuilder::<Postgres>::new(
        "INSERT INTO bdu_sbom_component_aliases (component_id, candidate, normalized_candidate, source) ",
    );
    query.push_values(candidates.iter(), |mut values, candidate| {
        values
            .push_bind(component_id)
            .push_bind(&candidate.raw)
            .push_bind(&candidate.normalized)
            .push_bind(candidate.source.to_string());
    });
    query.push(" ON CONFLICT (component_id, normalized_candidate, source) DO NOTHING");
    query.build().execute(&mut **transaction).await?;
    Ok(())
}

async fn rebuild_bdu_aliases_for_records(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    records: &[BduComponent],
) -> Result<(), StorageError> {
    for chunk in records.chunks(5_000) {
        let mut delete =
            QueryBuilder::<Postgres>::new("DELETE FROM bdu_name_aliases WHERE bdu_id IN (");
        let mut separated = delete.separated(", ");
        for record in chunk {
            separated.push_bind(&record.id);
        }
        delete.push(")");
        delete.build().execute(&mut **transaction).await?;
    }

    let bdu_ids = records
        .iter()
        .map(|record| record.id.clone())
        .collect::<HashSet<_>>();
    let ranges = sqlx::query_as::<_, (String, i64, String)>(
        "SELECT bdu_id, id, name FROM bdu_version_ranges",
    )
    .fetch_all(&mut **transaction)
    .await?
    .into_iter()
    .filter(|(bdu_id, _, _)| bdu_ids.contains(bdu_id))
    .collect::<Vec<_>>();
    let records_by_id = records
        .iter()
        .map(|record| (record.id.as_str(), record))
        .collect::<HashMap<_, _>>();
    let aliases = ranges
        .iter()
        .flat_map(|(bdu_id, range_id, range_name)| {
            let record = records_by_id.get(bdu_id.as_str())?;
            Some(
                bdu_range_candidates(record, range_name)
                    .into_iter()
                    .map(|candidate| (bdu_id.clone(), *range_id, candidate))
                    .collect::<Vec<_>>(),
            )
        })
        .flatten()
        .collect::<Vec<_>>();
    for chunk in aliases.chunks(5_000) {
        if chunk.is_empty() {
            continue;
        }
        let mut insert = QueryBuilder::<Postgres>::new(
            "INSERT INTO bdu_name_aliases (bdu_id, range_id, alias, normalized_alias, source) ",
        );
        insert.push_values(chunk.iter(), |mut values, (bdu_id, range_id, candidate)| {
            values
                .push_bind(bdu_id)
                .push_bind(range_id)
                .push_bind(&candidate.raw)
                .push_bind(&candidate.normalized)
                .push_bind(candidate.source.to_string());
        });
        insert.push(" ON CONFLICT (range_id, normalized_alias, source) DO NOTHING");
        insert.build().execute(&mut **transaction).await?;
    }
    Ok(())
}

async fn rebuild_missing_bdu_aliases(pool: &PgPool) -> Result<(), StorageError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(BDU_ALIAS_BACKFILL_LOCK_KEY)
        .execute(&mut *transaction)
        .await?;
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT v.id, v.raw_json FROM bdu_vulnerabilities v WHERE EXISTS (SELECT 1 FROM bdu_version_ranges r WHERE r.bdu_id = v.id AND NOT EXISTS (SELECT 1 FROM bdu_name_aliases a WHERE a.range_id = r.id))",
    )
    .fetch_all(&mut *transaction)
    .await?;
    if rows.is_empty() {
        transaction.commit().await?;
        return Ok(());
    }

    let records = rows
        .into_iter()
        .map(|(_, raw_json)| serde_json::from_str::<BduComponent>(&raw_json))
        .collect::<Result<Vec<_>, _>>()?;
    for record in &records {
        let ranges = sqlx::query_as::<_, (i64, String)>(
            "SELECT id, name FROM bdu_version_ranges WHERE bdu_id = $1",
        )
        .bind(&record.id)
        .fetch_all(&mut *transaction)
        .await?;
        for (range_id, name) in ranges {
            sqlx::query("UPDATE bdu_version_ranges SET normalized_name = $1 WHERE id = $2")
                .bind(crate::matching::normalize_name(&name))
                .bind(range_id)
                .execute(&mut *transaction)
                .await?;
        }
    }
    rebuild_bdu_aliases_for_records(&mut transaction, &records).await?;
    transaction.commit().await?;
    Ok(())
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
        "INSERT INTO bdu_version_ranges (bdu_id, name, normalized_name, from_version, to_version, only_version, inclusive, from_major, from_minor, from_patch, to_major, to_minor, to_patch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(bdu_id)
    .bind(name)
    .bind(crate::matching::normalize_name(name))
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
