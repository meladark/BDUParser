use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
};

use sqlx::{FromRow, QueryBuilder, Sqlite, SqlitePool, sqlite::SqlitePoolOptions};

use crate::{
    bdu::Component as BduComponent,
    cyclonedx::{BomComponent, ParsedBom, SpecVersion},
    matching::{bdu_range_candidates, sbom_name_candidates, version_matches},
};

use super::{BduUpdateStats, StorageError, StoredBug, StoredSbom, streebog256_hex};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations/sqlite");

#[derive(Clone)]
pub struct SqliteStorage {
    pool: SqlitePool,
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
            "SELECT id, spec_version FROM sbom_documents WHERE content_hash = ?",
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
            let result = sqlx::query(
                "INSERT INTO sbom_components (document_id, bom_ref, group_name, name, version, purl, raw_json, major, minor, patch) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
            insert_sbom_aliases(&mut transaction, result.last_insert_rowid(), component).await?;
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

    #[allow(dead_code)]
    pub(crate) async fn upsert_bdu(&self, records: &[BduComponent]) -> Result<usize, StorageError> {
        Ok(self.upsert_bdu_with_stats(records).await?.new_records)
    }

    pub(crate) async fn upsert_bdu_with_stats(
        &self,
        records: &[BduComponent],
    ) -> Result<BduUpdateStats, StorageError> {
        let existing_alias_ids = sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT bdu_id FROM bdu_name_aliases WHERE range_id IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .collect::<HashSet<_>>();
        let mut transaction = self.pool.begin().await?;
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
                "SELECT raw_json FROM bdu_vulnerabilities WHERE id = ?",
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
                sqlx::query("UPDATE bdu_vulnerabilities SET raw_json = ? WHERE id = ?")
                    .bind(&payload)
                    .bind(&record.id)
                    .execute(&mut *transaction)
                    .await?;
            } else {
                stats.new_records += 1;
                sqlx::query("INSERT INTO bdu_vulnerabilities (id, raw_json) VALUES (?, ?)")
                    .bind(&record.id)
                    .bind(&payload)
                    .execute(&mut *transaction)
                    .await?;
            }
            alias_records.push(record.clone());

            sqlx::query("DELETE FROM bdu_version_ranges WHERE bdu_id = ?")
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
        let query = "SELECT sc.id, sc.raw_json, bv.id, bv.raw_json, sc.version, vr.name, vr.from_version, vr.to_version, vr.only_version, vr.inclusive FROM sbom_components sc INNER JOIN bdu_version_ranges vr ON (sc.name = vr.name OR EXISTS (SELECT 1 FROM sbom_component_aliases sa INNER JOIN bdu_name_aliases ba ON sa.normalized_candidate = ba.normalized_alias WHERE sa.component_id = sc.id AND ba.range_id = vr.id)) INNER JOIN bdu_vulnerabilities bv ON vr.bdu_id = bv.id WHERE sc.document_id = ? ORDER BY sc.name, sc.version";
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
            "SELECT id, bom_ref, group_name, name, version, purl, raw_json FROM sbom_components WHERE document_id = ? ORDER BY id",
        )
        .bind(document_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(component_from_row).collect()
    }

    async fn ensure_sbom_aliases(&self, document_id: i64) -> Result<(), StorageError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sbom_component_aliases WHERE component_id IN (SELECT id FROM sbom_components WHERE document_id = ?)",
        )
        .bind(document_id)
        .fetch_one(&self.pool)
        .await?;
        if count > 0 {
            return Ok(());
        }

        let rows = sqlx::query_as::<_, ComponentRow>(
            "SELECT id, bom_ref, group_name, name, version, purl, raw_json FROM sbom_components WHERE document_id = ? ORDER BY id",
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
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    component_id: i64,
    component: &BomComponent,
) -> Result<(), StorageError> {
    let candidates = sbom_name_candidates(component);
    if candidates.is_empty() {
        return Ok(());
    }
    let mut query = QueryBuilder::<Sqlite>::new(
        "INSERT INTO sbom_component_aliases (component_id, candidate, normalized_candidate, source) ",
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
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    records: &[BduComponent],
) -> Result<(), StorageError> {
    for chunk in records.chunks(500) {
        let mut delete =
            QueryBuilder::<Sqlite>::new("DELETE FROM bdu_name_aliases WHERE bdu_id IN (");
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
    for chunk in aliases.chunks(500) {
        if chunk.is_empty() {
            continue;
        }
        let mut insert = QueryBuilder::<Sqlite>::new(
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

async fn rebuild_missing_bdu_aliases(pool: &SqlitePool) -> Result<(), StorageError> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT v.id, v.raw_json FROM bdu_vulnerabilities v WHERE EXISTS (SELECT 1 FROM bdu_version_ranges r WHERE r.bdu_id = v.id AND NOT EXISTS (SELECT 1 FROM bdu_name_aliases a WHERE a.range_id = r.id))",
    )
    .fetch_all(pool)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }

    let records = rows
        .into_iter()
        .map(|(_, raw_json)| serde_json::from_str::<BduComponent>(&raw_json))
        .collect::<Result<Vec<_>, _>>()?;
    let mut transaction = pool.begin().await?;
    for record in &records {
        let ranges = sqlx::query_as::<_, (i64, String)>(
            "SELECT id, name FROM bdu_version_ranges WHERE bdu_id = ?",
        )
        .bind(&record.id)
        .fetch_all(&mut *transaction)
        .await?;
        for (range_id, name) in ranges {
            sqlx::query("UPDATE bdu_version_ranges SET normalized_name = ? WHERE id = ?")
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
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    bdu_id: &str,
    name: &str,
    from: Option<&str>,
    to: Option<&str>,
    only: Option<&str>,
    inclusive: bool,
) -> Result<(), StorageError> {
    sqlx::query(
        "INSERT INTO bdu_version_ranges (bdu_id, name, normalized_name, from_version, to_version, only_version, inclusive, from_major, from_minor, from_patch, to_major, to_minor, to_patch) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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

fn version_part(version: Option<&str>, index: usize) -> i64 {
    version
        .and_then(|value| value.split(['.', '-', '+']).nth(index))
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, path::PathBuf};

    use serde_json::json;

    use super::*;
    use crate::{
        bdu::{Component as BduComponent, Version},
        cyclonedx::{BomComponent, BomFormat, ParsedBom, SpecVersion},
    };

    fn bdu_record(id: &str, name: &str, versions: Vec<Version>) -> BduComponent {
        BduComponent {
            id: id.to_string(),
            name: Some(vec![name.to_string()]),
            versions,
            ..Default::default()
        }
    }

    fn sbom() -> ParsedBom {
        ParsedBom {
            format: BomFormat::Json,
            spec_version: SpecVersion::V1_7,
            components: vec![("openssl", "1.0.0"), ("zlib", "3.0.0"), ("curl", "1.0.0")]
                .into_iter()
                .map(|(name, version)| BomComponent {
                    bom_ref: None,
                    group: None,
                    name: name.to_string(),
                    version: Some(version.to_string()),
                    purl: None,
                    raw: json!({"name": name, "version": version}),
                })
                .collect(),
            document: json!({"bomFormat": "CycloneDX", "specVersion": "1.7"}),
        }
    }

    #[tokio::test]
    async fn reports_new_updated_and_unchanged_bdu_records() {
        let path = PathBuf::from(format!(
            "{}/bdu-storage-update-stats-{}.sqlite",
            std::env::temp_dir().display(),
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let storage = SqliteStorage::open(path.clone()).await.unwrap();
        let mut records = vec![
            bdu_record("BDU:openssl", "openssl", Vec::new()),
            bdu_record(
                "BDU:zlib",
                "zlib",
                vec![Version {
                    from: Some("2.0".to_string()),
                    to: None,
                    only: None,
                    inclusive: false,
                    name: "zlib".to_string(),
                }],
            ),
            bdu_record("BDU:curl", "curl", Vec::new()),
        ];

        let first = storage.upsert_bdu_with_stats(&records).await.unwrap();
        assert_eq!(first.total_records, 3);
        assert_eq!(first.new_records, 3);
        assert_eq!(first.updated_records, 0);
        assert_eq!(first.unchanged_records, 0);

        let second = storage.upsert_bdu_with_stats(&records).await.unwrap();
        assert_eq!(second.total_records, 3);
        assert_eq!(second.new_records, 0);
        assert_eq!(second.updated_records, 0);
        assert_eq!(second.unchanged_records, 3);
        let unchanged_range: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT from_version, to_version FROM bdu_version_ranges WHERE bdu_id = ?",
        )
        .bind("BDU:zlib")
        .fetch_one(&storage.pool)
        .await
        .unwrap();
        assert_eq!(unchanged_range.0.as_deref(), Some("2.0"));
        assert_eq!(unchanged_range.1, None);

        records[1].versions[0].from = Some("4.0".to_string());
        let third = storage.upsert_bdu_with_stats(&records).await.unwrap();
        assert_eq!(third.total_records, 3);
        assert_eq!(third.new_records, 0);
        assert_eq!(third.updated_records, 1);
        assert_eq!(third.unchanged_records, 2);
        let updated_range: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT from_version, to_version FROM bdu_version_ranges WHERE bdu_id = ?",
        )
        .bind("BDU:zlib")
        .fetch_one(&storage.pool)
        .await
        .unwrap();
        assert_eq!(updated_range.0.as_deref(), Some("4.0"));
        assert_eq!(updated_range.1, None);

        drop(storage);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn rebuilds_missing_bdu_aliases_when_reopening_a_legacy_database() {
        let path = PathBuf::from(format!(
            "{}/bdu-storage-legacy-aliases-{}.sqlite",
            std::env::temp_dir().display(),
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let storage = SqliteStorage::open(path.clone()).await.unwrap();
        storage
            .upsert_bdu_with_stats(&[bdu_record(
                "BDU:openssl",
                "OpenSSL",
                vec![
                    Version {
                        only: Some("3.0.0".to_string()),
                        name: "OpenSSL".to_string(),
                        ..Default::default()
                    },
                    Version {
                        only: Some("99.0.0".to_string()),
                        name: "Unrelated Product".to_string(),
                        ..Default::default()
                    },
                ],
            )])
            .await
            .unwrap();
        drop(storage);

        let pool = SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        sqlx::query(
            "DELETE FROM bdu_name_aliases WHERE range_id = (SELECT id FROM bdu_version_ranges WHERE name = 'Unrelated Product')",
        )
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let storage = SqliteStorage::open(path.clone()).await.unwrap();
        let mut document = sbom();
        document.components = vec![BomComponent {
            bom_ref: None,
            group: None,
            name: "unrelated product".to_string(),
            version: Some("99.0.0".to_string()),
            purl: None,
            raw: json!({"name": "openssl", "version": "3.0.0"}),
        }];
        let saved = storage.save_sbom(b"legacy-alias", &document).await.unwrap();
        let findings = storage.find_bugs(saved.id, false).await.unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].vuln.id, "BDU:openssl");
        assert_eq!(findings[0].matched_range.name, "Unrelated Product");

        drop(storage);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn matches_normalized_and_purl_aliases_without_duplicate_findings() {
        let path = PathBuf::from(format!(
            "{}/bdu-storage-aliases-{}.sqlite",
            std::env::temp_dir().display(),
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let storage = SqliteStorage::open(path.clone()).await.unwrap();
        let record = bdu_record(
            "BDU:openssl",
            "OpenSSL",
            vec![Version {
                only: Some("3.0.0".to_string()),
                name: "OpenSSL".to_string(),
                ..Default::default()
            }],
        );
        storage.upsert_bdu_with_stats(&[record]).await.unwrap();

        let mut document = sbom();
        document.components = vec![BomComponent {
            bom_ref: None,
            group: None,
            name: "openssl".to_string(),
            version: Some("3.0.0".to_string()),
            purl: Some("pkg:generic/openssl@3.0.0".to_string()),
            raw: json!({"name": "openssl", "version": "3.0.0"}),
        }];
        let saved = storage.save_sbom(b"alias-sbom", &document).await.unwrap();
        let findings = storage.find_bugs(saved.id, false).await.unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].vuln.id, "BDU:openssl");
        assert_eq!(findings[0].matched_range.name, "OpenSSL");

        drop(storage);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn aliases_are_bound_to_the_matching_bdu_range() {
        let path = PathBuf::from(format!(
            "{}/bdu-storage-range-specific-aliases-{}.sqlite",
            std::env::temp_dir().display(),
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let storage = SqliteStorage::open(path.clone()).await.unwrap();
        let record = BduComponent {
            id: "BDU:multi-product".to_string(),
            versions: vec![
                Version {
                    name: "OpenSSL".to_string(),
                    only: Some("3.0.0".to_string()),
                    ..Default::default()
                },
                Version {
                    name: "Unrelated Product".to_string(),
                    only: Some("99.0.0".to_string()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        storage.upsert_bdu_with_stats(&[record]).await.unwrap();
        let mut document = sbom();
        document.components = vec![BomComponent {
            bom_ref: None,
            group: None,
            name: "openssl".to_string(),
            version: Some("3.0.0".to_string()),
            purl: None,
            raw: json!({"name": "openssl", "version": "3.0.0"}),
        }];
        let saved = storage
            .save_sbom(b"range-specific", &document)
            .await
            .unwrap();
        let findings = storage.find_bugs(saved.id, false).await.unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].matched_range.name, "OpenSSL");
        assert_eq!(findings[0].matched_range.only.as_deref(), Some("3.0.0"));

        drop(storage);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn overlapping_ranges_return_one_finding_per_vulnerability() {
        let path = PathBuf::from(format!(
            "{}/bdu-storage-overlapping-ranges-{}.sqlite",
            std::env::temp_dir().display(),
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let storage = SqliteStorage::open(path.clone()).await.unwrap();
        storage
            .upsert_bdu_with_stats(&[BduComponent {
                id: "BDU:overlap".to_string(),
                versions: vec![
                    Version {
                        name: "OpenSSL".to_string(),
                        from: Some("1.0.0".to_string()),
                        to: Some("4.0.0".to_string()),
                        inclusive: false,
                        ..Default::default()
                    },
                    Version {
                        name: "OpenSSL".to_string(),
                        from: Some("2.0.0".to_string()),
                        to: Some("3.0.0".to_string()),
                        inclusive: false,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }])
            .await
            .unwrap();
        let mut document = sbom();
        document.components = vec![BomComponent {
            bom_ref: None,
            group: None,
            name: "openssl".to_string(),
            version: Some("2.5.0".to_string()),
            purl: None,
            raw: json!({"name": "openssl", "version": "2.5.0"}),
        }];
        let saved = storage.save_sbom(b"overlap", &document).await.unwrap();
        assert_eq!(storage.find_bugs(saved.id, false).await.unwrap().len(), 1);

        drop(storage);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn duplicate_component_rows_return_distinct_findings() {
        let path = PathBuf::from(format!(
            "{}/bdu-storage-duplicate-components-{}.sqlite",
            std::env::temp_dir().display(),
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let storage = SqliteStorage::open(path.clone()).await.unwrap();
        storage
            .upsert_bdu_with_stats(&[bdu_record(
                "BDU:openssl",
                "OpenSSL",
                vec![Version {
                    name: "OpenSSL".to_string(),
                    ..Default::default()
                }],
            )])
            .await
            .unwrap();
        let component = BomComponent {
            bom_ref: None,
            group: None,
            name: "openssl".to_string(),
            version: Some("1.0.0".to_string()),
            purl: None,
            raw: json!({"name": "openssl", "version": "1.0.0"}),
        };
        let document = ParsedBom {
            components: vec![component.clone(), component],
            ..sbom()
        };
        let saved = storage
            .save_sbom(b"duplicate-components", &document)
            .await
            .unwrap();
        let findings = storage.find_bugs(saved.id, false).await.unwrap();
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .all(|finding| finding.vuln.id == "BDU:openssl")
        );

        drop(storage);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn matches_unconditional_and_open_ended_ranges_and_counts_inserts() {
        let path = PathBuf::from(format!(
            "{}/bdu-storage-ranges-{}.sqlite",
            std::env::temp_dir().display(),
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let storage = SqliteStorage::open(path.clone()).await.unwrap();
        let records = vec![
            bdu_record("BDU:openssl", "openssl", Vec::new()),
            bdu_record(
                "BDU:zlib",
                "zlib",
                vec![Version {
                    from: Some("2.0".to_string()),
                    to: None,
                    only: None,
                    inclusive: false,
                    name: "zlib".to_string(),
                }],
            ),
            bdu_record(
                "BDU:curl",
                "curl",
                vec![Version {
                    from: None,
                    to: Some("2.0".to_string()),
                    only: None,
                    inclusive: true,
                    name: "curl".to_string(),
                }],
            ),
        ];

        assert_eq!(storage.upsert_bdu(&records).await.unwrap(), 3);
        assert_eq!(storage.upsert_bdu(&records).await.unwrap(), 0);
        let saved = storage.save_sbom(b"range-sbom", &sbom()).await.unwrap();
        let bugs = storage.find_bugs(saved.id, false).await.unwrap();
        let ids: HashSet<_> = bugs.into_iter().map(|bug| bug.vuln.id).collect();

        assert_eq!(
            ids,
            HashSet::from([
                "BDU:openssl".to_string(),
                "BDU:zlib".to_string(),
                "BDU:curl".to_string(),
            ])
        );

        drop(storage);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn stores_sql_like_component_and_bdu_names_without_changing_schema() {
        let path = PathBuf::from(format!(
            "{}/bdu-storage-sql-like-names-{}.sqlite",
            std::env::temp_dir().display(),
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let storage = SqliteStorage::open(path.clone()).await.unwrap();
        let malicious_name = "openssl'); DROP TABLE bdu_vulnerabilities; --";
        let record = bdu_record(
            "BDU:malicious'; DROP TABLE bdu_vulnerabilities; --",
            malicious_name,
            Vec::new(),
        );
        storage.upsert_bdu(&[record]).await.unwrap();

        let mut document = sbom();
        document.components[0].name = malicious_name.to_string();
        let saved = storage
            .save_sbom(b"sql-like-names", &document)
            .await
            .unwrap();
        let bugs = storage.find_bugs(saved.id, true).await.unwrap();
        assert_eq!(bugs.len(), 1);
        assert_eq!(bugs[0].component.name, malicious_name);
        assert_eq!(storage.sbom_document_count().await.unwrap(), 1);
        let table_counts: (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM bdu_vulnerabilities), (SELECT COUNT(*) FROM bdu_version_ranges), (SELECT COUNT(*) FROM sbom_documents), (SELECT COUNT(*) FROM sbom_components)",
        )
        .fetch_one(&storage.pool)
        .await
        .unwrap();
        assert_eq!(table_counts, (1, 1, 1, 3));
        assert_eq!(storage.upsert_bdu(&[]).await.unwrap(), 0);

        drop(storage);
        let _ = std::fs::remove_file(path);
    }
}
