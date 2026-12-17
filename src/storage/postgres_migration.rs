use serde_json::Value;
use sqlx::{PgPool, Row};

use super::{StorageError, streebog256_hex};
use crate::matching::normalize_name;

pub(crate) async fn migrate_intermediate(pool: &PgPool) -> Result<(), StorageError> {
    let mut transaction = pool.begin().await?;
    let rows = sqlx::query(
        "SELECT document_id, bom_ref, group_name, name, version, purl, raw_json, major, minor, patch FROM public.sbom_components",
    )
    .fetch_all(&mut *transaction)
    .await?;
    for row in rows {
        let document_id: i64 = row.try_get("document_id")?;
        let name: String = row.try_get("name")?;
        let version: Option<String> = row.try_get("version")?;
        let raw_json: String = row.try_get("raw_json")?;
        let raw_value = serde_json::from_str::<Value>(&raw_json).unwrap_or(Value::Null);
        let bom_ref: Option<String> = row.try_get("bom_ref")?;
        let group: Option<String> = row.try_get("group_name")?;
        let purl: Option<String> = row.try_get("purl")?;
        let normalized_raw_json = serde_json::to_string(&serde_json::json!({
            "bom_ref": bom_ref.clone(),
            "group": group.clone(),
            "name": name.clone(),
            "version": version.clone(),
            "purl": purl.clone(),
            "raw": raw_value,
        }))?;
        sqlx::query(
            "INSERT INTO bdu_sbom_components (document_id, bom_ref, group_name, name, version, purl, raw_json, major, minor, patch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (document_id, name, version, purl) DO NOTHING",
        )
        .bind(document_id)
        .bind(bom_ref)
        .bind(group)
        .bind(name)
        .bind(&version)
        .bind(purl)
        .bind(normalized_raw_json)
        .bind(row.try_get::<Option<i32>, _>("major")?.unwrap_or_default())
        .bind(row.try_get::<Option<i32>, _>("minor")?.unwrap_or_default())
        .bind(row.try_get::<Option<i32>, _>("patch")?.unwrap_or_default())
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}

pub(crate) async fn migrate_legacy(
    pool: &PgPool,
    migrate_legacy_sbom: bool,
) -> Result<(), StorageError> {
    let mut transaction = pool.begin().await?;

    let vulnerabilities =
        sqlx::query(r#"SELECT id, "raw"::text FROM public."BDU" WHERE id IS NOT NULL"#)
            .fetch_all(&mut *transaction)
            .await?;
    for row in vulnerabilities {
        let id: String = row.try_get("id")?;
        let raw_json: String = row
            .try_get::<Option<String>, _>(1)?
            .unwrap_or_else(|| "{}".to_string());
        sqlx::query(
            "INSERT INTO bdu_vulnerabilities (id, raw_json) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET raw_json = EXCLUDED.raw_json",
        )
        .bind(id)
        .bind(raw_json)
        .execute(&mut *transaction)
        .await?;
    }

    let ranges = sqlx::query(
        r#"SELECT name, "from", "to", "only", inclusive, from_major, from_minor,
            from_patch, to_major, to_minor, to_patch, id_bdu
           FROM public.components
           WHERE id_bdu IS NOT NULL"#,
    )
    .fetch_all(&mut *transaction)
    .await?;
    for row in ranges {
        let Some(name) = row.try_get::<Option<String>, _>("name")? else {
            continue;
        };
        sqlx::query(
            "INSERT INTO bdu_version_ranges (bdu_id, name, normalized_name, from_version, to_version, only_version, inclusive, from_major, from_minor, from_patch, to_major, to_minor, to_patch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) ON CONFLICT DO NOTHING",
        )
        .bind(row.try_get::<String, _>("id_bdu")?)
        .bind(&name)
        .bind(normalize_name(&name))
        .bind(normalize_bound(row.try_get::<Option<String>, _>("from")?))
        .bind(normalize_bound(row.try_get::<Option<String>, _>("to")?))
        .bind(normalize_bound(row.try_get::<Option<String>, _>("only")?))
        .bind(row.try_get::<Option<bool>, _>("inclusive")?.unwrap_or(false))
        .bind(row.try_get::<Option<i32>, _>("from_major")?.unwrap_or_default())
        .bind(row.try_get::<Option<i32>, _>("from_minor")?.unwrap_or_default())
        .bind(row.try_get::<Option<i32>, _>("from_patch")?.unwrap_or_default())
        .bind(row.try_get::<Option<i32>, _>("to_major")?.unwrap_or_default())
        .bind(row.try_get::<Option<i32>, _>("to_minor")?.unwrap_or_default())
        .bind(row.try_get::<Option<i32>, _>("to_patch")?.unwrap_or_default())
        .execute(&mut *transaction)
        .await?;
    }

    if !migrate_legacy_sbom {
        transaction.commit().await?;
        return Ok(());
    }

    let documents = sqlx::query(r#"SELECT id, sbom::text FROM public."SBOM_raw""#)
        .fetch_all(&mut *transaction)
        .await?;
    for row in documents {
        let legacy_id: i32 = row.try_get("id")?;
        let source: String = row.try_get::<Option<String>, _>(1)?.unwrap_or_default();
        let source_bytes = source.as_bytes();
        let hash = streebog256_hex(source_bytes);
        let spec_version = serde_json::from_str::<serde_json::Value>(&source)
            .ok()
            .and_then(|value| {
                value
                    .get("specVersion")
                    .and_then(|value| value.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "1.5".to_string());
        sqlx::query(
            "INSERT INTO sbom_documents (content_hash, spec_version, source_bytes, normalized_json) VALUES ($1, $2, $3, $4) ON CONFLICT (content_hash) DO NOTHING",
        )
        .bind(&hash)
        .bind(spec_version)
        .bind(source_bytes)
        .bind(&source)
        .execute(&mut *transaction)
        .await?;
        let document_id: i64 =
            sqlx::query_scalar("SELECT id FROM sbom_documents WHERE content_hash = $1")
                .bind(&hash)
                .fetch_one(&mut *transaction)
                .await?;

        let components = sqlx::query(
            r#"SELECT name, version, "raw"::text FROM public.sbom_components WHERE "SBOM_raw" = $1"#,
        )
        .bind(legacy_id)
        .fetch_all(&mut *transaction)
        .await?;
        for component in components {
            let Some(name) = component.try_get::<Option<String>, _>("name")? else {
                continue;
            };
            let version: Option<String> = component.try_get("version")?;
            let raw_json: String = component
                .try_get::<Option<String>, _>(2)?
                .unwrap_or_else(|| "{}".to_string());
            let raw_value = serde_json::from_str::<Value>(&raw_json).unwrap_or(Value::Null);
            let bom_ref = raw_value
                .get("bom-ref")
                .and_then(Value::as_str)
                .map(str::to_string);
            let group = raw_value
                .get("group")
                .and_then(Value::as_str)
                .map(str::to_string);
            let purl = raw_value
                .get("purl")
                .and_then(Value::as_str)
                .map(str::to_string);
            let normalized_raw_json = serde_json::to_string(&serde_json::json!({
                "bom_ref": bom_ref.clone(),
                "group": group.clone(),
                "name": name.clone(),
                "version": version.clone(),
                "purl": purl.clone(),
                "raw": raw_value,
            }))?;
            sqlx::query(
                "INSERT INTO bdu_sbom_components (document_id, bom_ref, group_name, name, version, purl, raw_json, major, minor, patch) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (document_id, name, version, purl) DO UPDATE SET bom_ref = COALESCE(EXCLUDED.bom_ref, bdu_sbom_components.bom_ref), group_name = COALESCE(EXCLUDED.group_name, bdu_sbom_components.group_name), raw_json = EXCLUDED.raw_json",
            )
            .bind(document_id)
            .bind(bom_ref)
            .bind(group)
            .bind(name)
            .bind(&version)
            .bind(purl)
            .bind(normalized_raw_json)
            .bind(version_part(version.as_deref(), 0))
            .bind(version_part(version.as_deref(), 1))
            .bind(version_part(version.as_deref(), 2))
            .execute(&mut *transaction)
            .await?;
        }
    }

    transaction.commit().await?;
    Ok(())
}

fn version_part(version: Option<&str>, index: usize) -> i32 {
    version
        .and_then(|value| value.split(['.', '-', '+']).nth(index))
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or_default()
}

fn normalize_bound(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}
