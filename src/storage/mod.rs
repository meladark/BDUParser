mod postgres;
mod postgres_migration;
mod sqlite;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use streebog::{Digest, Streebog256};
use thiserror::Error;

use crate::cyclonedx::{BomComponent, ParsedBom, SpecVersion};

pub use postgres::{PostgresSchemaKind, PostgresStorage, classify_postgres_schema};
pub use sqlite::SqliteStorage;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatabaseConfig {
    Sqlite { path: PathBuf },
    Postgres { url: String },
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("storage backend is not implemented: {0}")]
    UnsupportedBackend(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("invalid stored CycloneDX version: {0}")]
    InvalidSpecVersion(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredSbom {
    pub id: i64,
    pub hash: String,
    pub spec_version: SpecVersion,
    pub components: Vec<BomComponent>,
    pub cached: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct StoredBug {
    pub component: BomComponent,
    pub vuln: crate::bdu::Component,
    pub matched_range: crate::bdu::Version,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BduUpdateStats {
    pub new_records: usize,
    pub updated_records: usize,
    pub unchanged_records: usize,
    pub total_records: usize,
}

#[derive(Clone)]
pub enum Storage {
    Sqlite(SqliteStorage),
    Postgres(PostgresStorage),
}

impl Storage {
    pub async fn open(config: DatabaseConfig) -> Result<Self, StorageError> {
        match config {
            DatabaseConfig::Sqlite { path } => Ok(Self::Sqlite(SqliteStorage::open(path).await?)),
            DatabaseConfig::Postgres { url } => {
                Ok(Self::Postgres(PostgresStorage::open(url).await?))
            }
        }
    }

    pub async fn save_sbom(
        &self,
        source_bytes: &[u8],
        parsed: &ParsedBom,
    ) -> Result<StoredSbom, StorageError> {
        match self {
            Self::Sqlite(storage) => storage.save_sbom(source_bytes, parsed).await,
            Self::Postgres(storage) => storage.save_sbom(source_bytes, parsed).await,
        }
    }

    pub async fn sbom_document_count(&self) -> Result<i64, StorageError> {
        match self {
            Self::Sqlite(storage) => storage.sbom_document_count().await,
            Self::Postgres(storage) => storage.sbom_document_count().await,
        }
    }

    #[allow(dead_code)]
    pub(crate) async fn upsert_bdu(
        &self,
        records: &[crate::bdu::Component],
    ) -> Result<usize, StorageError> {
        match self {
            Self::Sqlite(storage) => storage.upsert_bdu(records).await,
            Self::Postgres(storage) => storage.upsert_bdu(records).await,
        }
    }

    pub(crate) async fn upsert_bdu_with_stats(
        &self,
        records: &[crate::bdu::Component],
    ) -> Result<BduUpdateStats, StorageError> {
        match self {
            Self::Sqlite(storage) => storage.upsert_bdu_with_stats(records).await,
            Self::Postgres(storage) => storage.upsert_bdu_with_stats(records).await,
        }
    }

    pub(crate) async fn find_bugs(
        &self,
        document_id: i64,
        full: bool,
    ) -> Result<Vec<StoredBug>, StorageError> {
        match self {
            Self::Sqlite(storage) => storage.find_bugs(document_id, full).await,
            Self::Postgres(storage) => storage.find_bugs(document_id, full).await,
        }
    }
}

pub(crate) fn streebog256_hex(input: &[u8]) -> String {
    let mut hasher = Streebog256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}
