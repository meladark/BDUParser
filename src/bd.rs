use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

// #![crate_name = "doc"]
use crate::{
    bdu::{self, Component, xlsx_parser},
    cyclonedx::{self, BomComponent, ParsedBom},
    sbom5,
    storage::{BduUpdateStats, DatabaseConfig, Storage, StoredBug},
};
use log::{debug, error, info};
use postgres::types::Json;
use regex::Regex;
use serde_derive::{Deserialize, Serialize};
use serde_json::json;
use tempdir::TempDir;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Bugs {
    pub component: sbom5::Component,
    pub vuln: bdu::Component,
}

pub struct BD {
    client: Option<tokio_postgres::Client>,
    storage: Option<Storage>,
}

pub fn default_sqlite_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|home| {
                home.join("Library")
                    .join("Application Support")
                    .join("BDUParser")
                    .join("bdu.sqlite")
            })
            .unwrap_or_else(|| PathBuf::from("bdu.sqlite"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from("bdu.sqlite")
    }
}

async fn migrate_legacy_default_sqlite_path(path: &Path) -> Result<(), String> {
    let default_path = default_sqlite_path();
    migrate_legacy_sqlite_path(path, Path::new("bdu.sqlite"), &default_path).await
}

async fn migrate_legacy_sqlite_path(
    path: &Path,
    legacy_path: &Path,
    default_path: &Path,
) -> Result<(), String> {
    if path == default_path && legacy_path != path && legacy_path.exists() && !path.exists() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "Failed to create SQLite directory {}: {error}",
                    parent.display()
                )
            })?;
        }
        if fs::rename(legacy_path, path).is_err() {
            let source_storage = Storage::open(DatabaseConfig::Sqlite {
                path: legacy_path.to_path_buf(),
            })
            .await
            .map_err(|error| error.to_string())?;
            drop(source_storage);
            let source_pool = sqlx::SqlitePool::connect_with(
                sqlx::sqlite::SqliteConnectOptions::new().filename(legacy_path),
            )
            .await
            .map_err(|error| error.to_string())?;
            sqlx::query("VACUUM INTO ?")
                .bind(path.to_string_lossy().as_ref())
                .execute(&source_pool)
                .await
                .map_err(|error| format!("Failed to copy legacy SQLite database: {error}"))?;
            source_pool.close().await;
            fs::remove_file(legacy_path)
                .map_err(|error| format!("Failed to remove legacy SQLite database: {error}"))?;
        }
    }
    Ok(())
}

impl BD {
    #[allow(dead_code)]
    /// Создание нового подключения.
    ///
    /// # Arguments
    ///
    /// * `postgres_url` - Параметры подключения к Постгрес.
    ///
    /// # Example
    ///
    /// Пример для урла - *postgresql://bdu:bdu@localhost:5433/bdu*
    pub async fn new(postgres_url: &String) -> Result<Self, String> {
        info!("Opening PostgreSQL storage backend");
        let storage = Storage::open(DatabaseConfig::Postgres {
            url: postgres_url.to_string(),
        })
        .await
        .map_err(|error| format!("Error connect: {}", error))?;
        Ok(Self {
            client: None,
            storage: Some(storage),
        })
    }
    /// Создание нового default подключения.
    /// Стандартное подключение - *postgresql://bdu:bdu@localhost:5433/bdu*
    pub async fn default() -> Result<Self, String> {
        Self::new(&"postgresql://bdu:bdu@localhost:5433/bdu".to_string()).await
    }

    pub async fn sqlite(path: impl AsRef<Path>) -> Result<Self, String> {
        migrate_legacy_default_sqlite_path(path.as_ref()).await?;
        if let Some(parent) = path
            .as_ref()
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "Failed to create SQLite directory {}: {error}",
                    parent.display()
                )
            })?;
        }
        let storage = Storage::open(DatabaseConfig::Sqlite {
            path: path.as_ref().to_path_buf(),
        })
        .await
        .map_err(|error| error.to_string())?;
        Ok(Self {
            client: None,
            storage: Some(storage),
        })
    }

    pub async fn from_database_url(database_url: &str) -> Result<Self, String> {
        if let Some(path) = database_url.strip_prefix("sqlite://") {
            return Self::sqlite(path).await;
        }
        if database_url.starts_with("postgres://") || database_url.starts_with("postgresql://") {
            let storage = Storage::open(DatabaseConfig::Postgres {
                url: database_url.to_string(),
            })
            .await
            .map_err(|error| error.to_string())?;
            Ok(Self {
                client: None,
                storage: Some(storage),
            })
        } else {
            Self::sqlite(database_url).await
        }
    }

    fn postgres_client(&self) -> Result<&tokio_postgres::Client, String> {
        self.client
            .as_ref()
            .ok_or_else(|| "PostgreSQL client is not available for this backend".to_string())
    }

    async fn find_bug_bd_one_query(&self, id: i32, full: bool) -> Result<Vec<Bugs>, String> {
        debug!(
            "Searching vulnerabilities for SBOM id {} (full_match={})",
            id, full
        );

        let query = if full {
            "SELECT public.sbom_components.\"raw\", public.\"BDU\".\"raw\"
            FROM public.sbom_components 
            INNER JOIN public.components 
            ON public.sbom_components.name = public.components.name INNER JOIN public.\"BDU\" ON public.components.id_bdu = public.\"BDU\".id
            WHERE public.sbom_components.\"SBOM_raw\" = $1 ORDER BY public.sbom_components.name ASC, public.sbom_components.version ASC;"
        } else {
            "SELECT
                --public.sbom_components.\"version\",
                --public.components.only,
                --sbom_components.major,
                --public.sbom_components.minor,
                --public.sbom_components.patch,
                --public.components.inclusive,
                --public.components.from_major,
                --public.components.from_minor,
                --public.components.from_patch,
                --public.components.to_major,
                --public.components.to_minor,
                --public.components.to_patch,
                public.sbom_components.\"raw\",
                public.\"BDU\".\"raw\"
            FROM
                public.sbom_components
                INNER JOIN public.components ON public.sbom_components.name = public.components.name
                INNER JOIN public.\"BDU\" ON public.components.id_bdu = public.\"BDU\".id
            WHERE
                public.sbom_components.\"SBOM_raw\" = $1
                AND (
                    public.sbom_components.version = public.components.only
                    OR (
                        (
                            public.sbom_components.major > public.components.from_major
                            OR (
                                public.sbom_components.major = public.components.from_major
                                AND public.sbom_components.minor > public.components.from_minor
                            )
                            OR (
                                public.sbom_components.major = public.components.from_major
                                AND public.sbom_components.minor = public.components.from_minor
                                AND public.sbom_components.patch >= public.components.from_patch
                            )
                        )
                        AND (
                            (
                                public.components.inclusive
                                AND (
                                    public.sbom_components.major < public.components.to_major
                                    OR (
                                        public.sbom_components.major <= public.components.to_major
                                        AND public.sbom_components.minor < public.components.to_minor
                                    )
                                    OR (
                                        public.sbom_components.major <= public.components.to_major
                                        AND public.sbom_components.minor <= public.components.to_minor
                                        AND public.sbom_components.patch < public.components.to_patch
                                    )
                                    OR (
                                        public.sbom_components.major = public.components.to_major
                                        AND public.sbom_components.minor = public.components.to_minor
                                        AND public.sbom_components.patch = public.components.to_patch
                                    )
                                )
                            )
                            OR (
                                NOT public.components.inclusive
                                AND (
                                    public.sbom_components.major < public.components.to_major
                                    OR (
                                        public.sbom_components.major <= public.components.to_major
                                        AND public.sbom_components.minor < public.components.to_minor
                                    )
                                    OR (
                                        public.sbom_components.major <= public.components.to_major
                                        AND public.sbom_components.minor <= public.components.to_minor
                                        AND public.sbom_components.patch < public.components.to_patch
                                    )
                                )
                            )
                        )
                    )
                )
            ORDER BY
                public.sbom_components.name ASC,
                public.sbom_components.version ASC;"
        };
        let row = self
            .postgres_client()?
            .query(query, &[&id])
            .await
            .map_err(|e| format!("Failed to query vulnerabilities for SBOM id {}: {}", id, e))?;

        let mut bugs = Vec::<Bugs>::new();
        for r in row {
            let c = r.get::<_, Json<sbom5::Component>>(0).0;
            let v = r.get::<_, Json<bdu::Component>>(1).0;
            bugs.push(Bugs {
                component: c,
                vuln: v,
            });
        }
        info!("Found {} vulnerabilities for SBOM id {}", bugs.len(), id);
        Ok(bugs)
    }

    #[allow(dead_code)]
    /// Обновление Базы данных БДУ.
    /// Необходимо чтобы в системе стоял *wget*.
    /// Не поддерживается Windows
    pub async fn update(&self) -> Result<(), String> {
        self.update_with_stats().await.map(|_| ())
    }

    pub async fn update_with_stats_from_xlsx(
        &self,
        xlsx_path: &Path,
    ) -> Result<BduUpdateStats, String> {
        let sheet_name = String::from("Уязвимости");
        let components = xlsx_parser(&xlsx_path.to_path_buf(), &sheet_name).ok_or_else(|| {
            format!(
                "Failed to parse local BDU XLSX file {:?}; expected sheet '{}'",
                xlsx_path, sheet_name
            )
        })?;
        self.upsert_bdu_components(&components).await
    }

    pub async fn update_with_stats(&self) -> Result<BduUpdateStats, String> {
        info!("Starting BDU dataset refresh");
        let tmp_dir = TempDir::new("BDUParser")
            .map_err(|e| format!("Не могу создать временную папку: {}", e))?;
        let path = tmp_dir.path();
        debug!("Using temporary directory for BDU refresh: {:?}", path);
        let file_path = path.join("vull.xlsx");
        let output = if cfg!(target_os = "windows") {
            error!("BDU refresh is not supported on Windows");
            return Err("Windows platform doesn`t support yet".to_string());
        } else {
            info!("Downloading BDU XLSX dataset");
            run_command(
                Command::new("wget")
                    .arg("--no-check-certificate")
                    .arg("https://bdu.fstec.ru/files/documents/vullist.xlsx")
                    .arg("-O")
                    .arg(&file_path),
                "Failed to download BDU XLSX dataset",
            )?
        };
        if output.status.success() {
            let bdu_components = xlsx_parser(&file_path, &String::from("Уязвимости"));
            let _ = tmp_dir.close();
            if let Some(components) = bdu_components {
                info!("Parsed {} BDU records from XLSX dataset", components.len());
                self.upsert_bdu_components(&components).await
            } else {
                error!("Failed to parse downloaded BDU XLSX dataset");
                Err("Faild to parse xlsx BDU".to_string())
            }
        } else {
            let _ = tmp_dir.close();
            let res = format!(
                "Get BDU database error: Status: {} Stderr: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            error!("{}", res);
            Err(res)
        }
    }

    async fn upsert_bdu_components(
        &self,
        components: &[Component],
    ) -> Result<BduUpdateStats, String> {
        if let Some(storage) = &self.storage {
            return storage
                .upsert_bdu_with_stats(components)
                .await
                .map_err(|error| error.to_string());
        }

        let new_records = self.upload(components).await?;
        Ok(BduUpdateStats {
            new_records,
            updated_records: 0,
            unchanged_records: components.len().saturating_sub(new_records),
            total_records: components.len(),
        })
    }

    #[allow(dead_code)]
    /// Поиск уязвимостей в sbom файле.
    /// Поддерживает CycloneDX XML и JSON версий 1.0–1.7.
    /// Нормализованный SBOM сохраняется в выбранном storage backend.
    ///
    /// # Arguments
    ///
    /// * `sbom_path` - Путь до sbom файла.
    /// * `full` - Найти все совпадения по именам, игнорируя версии.
    ///
    /// # Todo
    ///
    /// Хранить ли сырой пришедший файл?
    pub async fn find(&self, sbom_path: &String, full: bool) -> Result<Vec<Bugs>, String> {
        info!("Starting SBOM analysis for {}", sbom_path);
        let source = fs::read(sbom_path)
            .map_err(|error| format!("Failed to read SBOM {}: {}", sbom_path, error))?;
        let parsed = cyclonedx::parse_path(Path::new(sbom_path)).map_err(|error| {
            let message = format!("Failed to normalize SBOM file {}: {}", sbom_path, error);
            error!("{}", message);
            message
        })?;

        if let Some(storage) = &self.storage {
            let stored = storage
                .save_sbom(&source, &parsed)
                .await
                .map_err(|error| error.to_string())?;
            let bugs = storage
                .find_bugs(stored.id, full)
                .await
                .map_err(|error| error.to_string())?;
            return Ok(bugs
                .into_iter()
                .map(|bug| Bugs {
                    component: bom_component_to_sbom(&bug.component),
                    vuln: bug.vuln,
                })
                .collect());
        }

        let cin = serde_json::to_string(&normalized_sbom_json(&parsed)).map_err(|error| {
            format!(
                "Failed to serialize normalized SBOM {}: {}",
                sbom_path, error
            )
        })?;
        let ans = self
            .postgres_client()?
            .query(
                "INSERT INTO public.\"SBOM_raw\" (sbom) VALUES ($1) RETURNING id;",
                &[&json!(&cin)],
            )
            .await
            .map_err(|error| format!("Failed to insert raw SBOM for {}: {}", sbom_path, error))?;
        let sbom_id = ans
            .first()
            .map(|row| row.get::<_, i32>(0))
            .ok_or_else(|| format!("SBOM insert for {} returned no id", sbom_path))?;
        let components: Vec<sbom5::Component> = parsed
            .components
            .iter()
            .map(bom_component_to_sbom)
            .collect();
        if components.is_empty() {
            return Err("No one sbom components".to_string());
        }

        let re = Regex::new(
            r"(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)|(?<major_2>\d+)\.(?<minor_2>\d+)|(?<major_3>\d+)",
        )
        .map_err(|error| format!("Failed to build SBOM version regex: {}", error))?;
        let mut count = 0;
        for component in &components {
            let major = parse_version_fragment(
                component.version.as_ref(),
                &re,
                &["major", "major_2", "major_3"],
            );
            let minor =
                parse_version_fragment(component.version.as_ref(), &re, &["minor", "minor_2"]);
            let patch = parse_version_fragment(component.version.as_ref(), &re, &["patch"]);
            if self
                .postgres_client()?
                .execute(
                    "INSERT INTO public.sbom_components (name, version, major, minor, patch, \"SBOM_raw\", \"raw\") VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (name, version, \"SBOM_raw\") DO NOTHING",
                    &[&component.name, &component.version, &Some(major), &Some(minor), &Some(patch), &sbom_id, &json!(component)],
                )
                .await
                .map_err(|error| format!("Failed to insert SBOM component {}: {}", component.name, error))?
                > 0
            {
                count += 1;
            }
        }
        info!(
            "Stored {}/{} SBOM components for SBOM id {}",
            count,
            components.len(),
            sbom_id
        );
        self.find_bug_bd_one_query(sbom_id, full).await
    }

    /// Find vulnerabilities with the matched range prepared for report rendering.
    ///
    /// The public `find` method preserves the original BDU JSON payload. Reports
    /// need the selected range under the SBOM component name so alias matches
    /// remain visible in their vulnerable-version fields.
    pub async fn find_for_reports(
        &self,
        sbom_path: &String,
        full: bool,
    ) -> Result<Vec<Bugs>, String> {
        let Some(storage) = &self.storage else {
            return self.find(sbom_path, full).await;
        };
        let source = fs::read(sbom_path)
            .map_err(|error| format!("Failed to read SBOM {}: {}", sbom_path, error))?;
        let parsed = cyclonedx::parse_path(Path::new(sbom_path)).map_err(|error| {
            let message = format!("Failed to normalize SBOM file {}: {}", sbom_path, error);
            error!("{}", message);
            message
        })?;
        let stored = storage
            .save_sbom(&source, &parsed)
            .await
            .map_err(|error| error.to_string())?;
        let bugs = storage
            .find_bugs(stored.id, full)
            .await
            .map_err(|error| error.to_string())?;
        Ok(bugs
            .into_iter()
            .map(|bug: StoredBug| {
                let mut vuln = bug.vuln;
                let mut matched_range = bug.matched_range;
                matched_range.name = bug.component.name.clone();
                vuln.versions = vec![matched_range];
                Bugs {
                    component: bom_component_to_sbom(&bug.component),
                    vuln,
                }
            })
            .collect())
    }

    #[allow(dead_code)]
    async fn upload(&self, components: &[Component]) -> Result<usize, String> {
        info!("Uploading {} BDU records to PostgreSQL", components.len());
        self.postgres_client()?
            .batch_execute(
                "
            BEGIN;
            CREATE TABLE IF NOT EXISTS public.\"BDU_platform\"
            (
                id serial,
                bdu_id text,
                platform integer,
                PRIMARY KEY (id)
            );
    
            CREATE TABLE IF NOT EXISTS public.platform
            (
                name text COLLATE pg_catalog.\"default\",
                version text COLLATE pg_catalog.\"default\",
                pkey serial,
                CONSTRAINT platform_pkey PRIMARY KEY (pkey)
            );
    
            CREATE TABLE IF NOT EXISTS public.\"BDU\"
            (
                id text COLLATE pg_catalog.\"default\" NOT NULL,
                name text COLLATE pg_catalog.\"default\",
                \"desc\" text COLLATE pg_catalog.\"default\",
                vendors text[] COLLATE pg_catalog.\"default\",
                software_types text[] COLLATE pg_catalog.\"default\",
                class text COLLATE pg_catalog.\"default\",
                date text COLLATE pg_catalog.\"default\",
                cvss2 text COLLATE pg_catalog.\"default\",
                cvss3 text COLLATE pg_catalog.\"default\",
                severity text COLLATE pg_catalog.\"default\",
                possible_fix text COLLATE pg_catalog.\"default\",
                status text COLLATE pg_catalog.\"default\",
                exploit text COLLATE pg_catalog.\"default\",
                fix text COLLATE pg_catalog.\"default\",
                source_sites text[] COLLATE pg_catalog.\"default\",
                id_another_system text[] COLLATE pg_catalog.\"default\",
                info text COLLATE pg_catalog.\"default\",
                conn_is integer,
                \"CWE_info\" text[] COLLATE pg_catalog.\"default\",
                \"CWE_id\" text[] COLLATE pg_catalog.\"default\",
                \"raw\" json,
                CONSTRAINT \"BDU_pkey\" PRIMARY KEY (id)
            );
    
            COMMENT ON TABLE public.\"BDU\"
                IS 'Уязвимости спаршенные с бду. ';
    
            CREATE TABLE IF NOT EXISTS public.components
            (
                id serial,
                name text COLLATE pg_catalog.\"default\",
                \"from\" text COLLATE pg_catalog.\"default\",
                \"to\" text COLLATE pg_catalog.\"default\",
                \"only\" text COLLATE pg_catalog.\"default\",
                inclusive boolean,
                from_major integer,
                from_minor integer,
                from_patch integer,
                to_major integer,
                to_minor integer,
                to_patch integer,
                id_bdu text COLLATE pg_catalog.\"default\",
                CONSTRAINT components_pkey PRIMARY KEY (id)
            );
    
            ALTER TABLE IF EXISTS public.\"BDU_platform\"
                ADD FOREIGN KEY (platform)
                REFERENCES public.platform (pkey) MATCH SIMPLE
                ON UPDATE NO ACTION
                ON DELETE NO ACTION
                NOT VALID;
    
    
            ALTER TABLE IF EXISTS public.\"BDU_platform\"
                ADD FOREIGN KEY (bdu_id)
                REFERENCES public.\"BDU\" (id) MATCH SIMPLE
                ON UPDATE NO ACTION
                ON DELETE NO ACTION
                NOT VALID;
    
    
            ALTER TABLE IF EXISTS public.components
                ADD FOREIGN KEY (id_bdu)
                REFERENCES public.\"BDU\" (id) MATCH SIMPLE
                ON UPDATE NO ACTION
                ON DELETE NO ACTION
                NOT VALID;
    
            END;",
            )
            .await
            .expect("Error batch_execute");
        self.postgres_client()?
            .batch_execute(
                "
                BEGIN;
                CREATE TABLE IF NOT EXISTS public.\"SBOM_raw\"
                (
                    id serial,
                    sbom json,
                    PRIMARY KEY (id)
                );
                
                CREATE TABLE IF NOT EXISTS public.sbom_components
                (
                    id serial,
                    name text,
                    version text,
                    major integer,
                    minor integer,
                    patch integer,
                    \"SBOM_raw\" integer,
                    \"raw\" json,
                    PRIMARY KEY (id),
                    CONSTRAINT unique_component_key UNIQUE (name, version, \"SBOM_raw\")
                );
                
                ALTER TABLE IF EXISTS public.sbom_components
                    ADD FOREIGN KEY (\"SBOM_raw\")
                    REFERENCES public.\"SBOM_raw\" (id) MATCH SIMPLE
                    ON UPDATE NO ACTION
                    ON DELETE NO ACTION
                    NOT VALID;
                
                END;",
            )
            .await
            .expect("Error create components database");
        let re = Regex::new(
            r"^(?<major_full>[[:digit:]]+)\.(?<minor_full>[[:digit:]]+)\.(?<patch_full>[[:digit:]]+)|^(?<major_sep>[[:digit:]]+)\.(?<minor_sep>[[:digit:]]+)|^(?<major_only>[[:digit:]]+)"
        ).unwrap();
        let mut counter = 0;
        for component in components {
            let _k = self.postgres_client()?
                .query(
                    "SELECT public.\"BDU\".id FROM public.\"BDU\" WHERE public.\"BDU\".id = $1 LIMIT 1",
                    &[&component.id]
                ).await
                .expect("pizdec query");
            if _k.is_empty() {
                counter += 1;
                // TODO: Настроить правильные поля, к примеру время как время
                let _ = self.postgres_client()?
                    .execute(
                        "INSERT INTO public.\"BDU\" (
                    id, 
                    name, 
                    \"desc\", 
                    vendors, 
                    software_types, 
                    class, 
                    date, 
                    cvss2, 
                    cvss3, 
                    severity, 
                    possible_fix, 
                    status, 
                    exploit, 
                    fix, 
                    source_sites, 
                    id_another_system, 
                    info, 
                    conn_is, 
                    \"CWE_info\", 
                    \"CWE_id\",
                    \"raw\") 
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)",
                        &[
                            &component.id,
                            &component.name_vuln,
                            &component.desc_vuln,
                            &component.vendors,
                            &component.software_types,
                            &component.class_vuln,
                            &component.date,
                            &component.cvss2,
                            &component.cvss3,
                            &component.severity,
                            &component.possible_fix,
                            &component.status_vuln,
                            &component.exploit,
                            &component.fix,
                            &component.source_sites,
                            &component.id_another_system,
                            &component.info,
                            &component.conn_is,
                            &component.cwe.info,
                            &component.cwe.id,
                            &json!(component),
                        ]
                    ).await
                    .expect("pizdec");
                info!("Added new BDU id {}", component.id);
                let versions = &component.versions;
                {
                    if !versions.is_empty() {
                        for version in versions {
                            let _ = self.postgres_client()?
                                .execute(
                                    "INSERT INTO public.components (
                                            name, 
                                            \"from\", 
                                            \"to\", 
                                            \"only\", 
                                            inclusive, 
                                            from_major, 
                                            from_minor, 
                                            from_patch, 
                                            to_major, 
                                            to_minor, 
                                            to_patch, 
                                            id_bdu
                                        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
                                    &[
                                        &version.name,
                                        &version.from,
                                        &version.to,
                                        &version.only,
                                        &version.inclusive,
                                        &parse_version_fragment(
                                            version.from.as_ref(),
                                            &re,
                                            &["major_full", "major_sep", "major_only"],
                                        ),
                                        &parse_version_fragment(
                                            version.from.as_ref(),
                                            &re,
                                            &["minor_full", "minor_sep"],
                                        ),
                                        &parse_version_fragment(
                                            version.from.as_ref(),
                                            &re,
                                            &["patch_full"],
                                        ),
                                        &parse_version_fragment(
                                            version.to.as_ref(),
                                            &re,
                                            &["major_full", "major_sep", "major_only"],
                                        ),
                                        &parse_version_fragment(
                                            version.to.as_ref(),
                                            &re,
                                            &["minor_full", "minor_sep"],
                                        ),
                                        &parse_version_fragment(
                                            version.to.as_ref(),
                                            &re,
                                            &["patch_full"],
                                        ),
                                        &component.id,
                                    ]
                                ).await
                                .expect("pizdec");
                        }
                    } else {
                        if let Some(names) = &component.name {
                            for name in names {
                                let _ = self
                                    .postgres_client()?
                                    .execute(
                                        "INSERT INTO public.components (
                                        name, 
                                        \"from\", 
                                        \"to\", 
                                        \"only\", 
                                        inclusive, 
                                        from_major, 
                                        from_minor, 
                                        from_patch, 
                                        to_major, 
                                        to_minor, 
                                        to_patch, 
                                        id_bdu
                                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
                                        &[
                                            &name,
                                            &"".to_string(),
                                            &"".to_string(),
                                            &"".to_string(),
                                            &false,
                                            &0_i32,
                                            &0_i32,
                                            &0_i32,
                                            &0_i32,
                                            &0_i32,
                                            &0_i32,
                                            &component.id,
                                        ],
                                    )
                                    .await
                                    .expect("pizdec");
                            }
                        }
                    }
                }
                if let Some(platforms) = &component.platforms {
                    for platform in platforms {
                        let pl = self.postgres_client()?
                            .query(
                                "SELECT public.platform.pkey FROM public.platform WHERE ((name = $1) AND (version = $2)) LIMIT 1",
                                &[&platform.name, &platform.version]
                            ).await
                            .expect("pizdec");
                        if !pl.is_empty() {
                            for r in pl {
                                // TODO: по сути оно не нужно, так как не может быть иначе
                                let _id: i32 = r.get(0);
                                let _ = self
                                    .postgres_client()?
                                    .execute(
                                        "INSERT INTO public.\"BDU_platform\" (
                                            \"bdu_id\", 
                                            platform
                                        ) VALUES ($1, $2)",
                                        &[&component.id, &_id],
                                    )
                                    .await
                                    .expect("pizdec");
                            }
                            continue;
                        }
                        let pl = self.postgres_client()?
                            .query(
                                "INSERT INTO public.platform (name, version) VALUES ($1, $2) returning pkey",
                                &[&platform.name, &platform.version]
                            ).await
                            .expect("pizdec platform");
                        for r in pl {
                            // TODO: по сути оно не нужно, так как не может быть иначе
                            let _id: i32 = r.get(0);
                            let _ = self.postgres_client()?
                                .execute(
                                    "INSERT INTO public.\"BDU_platform\" (\"bdu_id\", platform) VALUES ($1, $2)",
                                    &[&component.id, &_id]
                                ).await
                                .expect("pizdec");
                        }
                    }
                }
            }
        }
        info!("Stored {}/{} new BDU records", counter, components.len());
        Ok(counter)
    }
}

pub fn load_sbom_components(sbom_path: &String) -> Result<Vec<sbom5::Component>, String> {
    info!(
        "Loading SBOM components for report summary from {}",
        sbom_path
    );
    let parsed = cyclonedx::parse_path(Path::new(sbom_path))
        .map_err(|error| format!("Failed to normalize SBOM file {}: {}", sbom_path, error))?;
    Ok(parsed
        .components
        .iter()
        .map(bom_component_to_sbom)
        .collect())
}

fn bom_component_to_sbom(component: &BomComponent) -> sbom5::Component {
    sbom5::Component {
        type_field: "library".to_string(),
        bom_ref: component.bom_ref.clone(),
        group: component.group.clone(),
        name: component.name.clone(),
        version: component.version.clone(),
        purl: component.purl.clone(),
        ..Default::default()
    }
}

fn normalized_sbom_json(parsed: &ParsedBom) -> serde_json::Value {
    if !parsed.document.is_null() {
        return parsed.document.clone();
    }
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": parsed.spec_version.to_string(),
        "version": 1,
        "components": parsed.components.iter().map(|component| {
            let mut value = serde_json::Map::new();
            value.insert("type".to_string(), json!("library"));
            value.insert("name".to_string(), json!(component.name));
            if let Some(version) = &component.version {
                value.insert("version".to_string(), json!(version));
            }
            if let Some(purl) = &component.purl {
                value.insert("purl".to_string(), json!(purl));
            }
            serde_json::Value::Object(value)
        }).collect::<Vec<_>>(),
    })
}

fn run_command(command: &mut Command, context: &str) -> Result<Output, String> {
    command.output().map_err(|e| format!("{}: {}", context, e))
}

fn parse_version_fragment(version: Option<&String>, re: &Regex, capture_names: &[&str]) -> i32 {
    version
        .and_then(|value| re.captures(value))
        .and_then(|captures| {
            capture_names.iter().find_map(|name| {
                captures
                    .name(name)
                    .and_then(|capture| capture.as_str().parse::<i32>().ok())
            })
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod compatibility_tests {
    use super::{BD, migrate_legacy_sqlite_path};
    use rust_xlsxwriter::Workbook;
    use sqlx::SqlitePool;

    #[allow(dead_code)]
    async fn legacy_update_result_type(database: &BD) -> Result<(), String> {
        database.update().await
    }

    #[test]
    fn legacy_update_signature_remains_compilable() {}

    #[tokio::test]
    async fn migrates_legacy_sqlite_path_only_when_new_path_is_absent() {
        let temp_dir = tempdir::TempDir::new("bdu-default-db-migration").unwrap();
        let legacy = temp_dir.path().join("bdu.sqlite");
        let current = temp_dir.path().join("Application Support/bdu.sqlite");
        std::fs::write(&legacy, b"sqlite").unwrap();

        migrate_legacy_sqlite_path(&current, &legacy, &current)
            .await
            .unwrap();

        assert!(current.exists());
        assert!(!legacy.exists());
    }

    #[tokio::test]
    async fn local_xlsx_update() {
        let temp_dir = tempdir::TempDir::new("bdu-local-update-test").unwrap();
        let xlsx_path = temp_dir.path().join("vullist.xlsx");
        let database_path = temp_dir.path().join("bdu.sqlite");
        let mut workbook = Workbook::new();
        let worksheet = workbook.add_worksheet();
        worksheet.set_name("Уязвимости").unwrap();
        worksheet.write_string(0, 0, "header").unwrap();
        worksheet.write_string(1, 0, "header").unwrap();
        worksheet.write_string(2, 0, "header").unwrap();
        worksheet.write_string(3, 0, "BDU:2026-0001").unwrap();
        workbook.save(&xlsx_path).unwrap();

        let database = BD::sqlite(&database_path).await.unwrap();
        let stats = database
            .update_with_stats_from_xlsx(&xlsx_path)
            .await
            .unwrap();
        assert_eq!(stats.new_records, 1);
        assert_eq!(stats.total_records, 1);

        let pool = SqlitePool::connect(&format!("sqlite://{}", database_path.display()))
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM bdu_vulnerabilities")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn local_xlsx_update_rejects_missing_expected_sheet() {
        let temp_dir = tempdir::TempDir::new("bdu-local-update-sheet-test").unwrap();
        let valid_xlsx_path = temp_dir.path().join("valid-vullist.xlsx");
        let invalid_xlsx_path = temp_dir.path().join("invalid-vullist.xlsx");
        let database_path = temp_dir.path().join("bdu.sqlite");
        let mut valid_workbook = Workbook::new();
        let valid_worksheet = valid_workbook.add_worksheet();
        valid_worksheet.set_name("Уязвимости").unwrap();
        valid_worksheet.write_string(0, 0, "header").unwrap();
        valid_worksheet.write_string(1, 0, "header").unwrap();
        valid_worksheet.write_string(2, 0, "header").unwrap();
        valid_worksheet.write_string(3, 0, "BDU:2026-0001").unwrap();
        valid_workbook.save(&valid_xlsx_path).unwrap();

        let mut invalid_workbook = Workbook::new();
        let invalid_worksheet = invalid_workbook.add_worksheet();
        invalid_worksheet.write_string(0, 0, "header").unwrap();
        invalid_worksheet.write_string(1, 0, "header").unwrap();
        invalid_worksheet.write_string(2, 0, "header").unwrap();
        invalid_worksheet
            .write_string(3, 0, "BDU:2026-0002")
            .unwrap();
        invalid_workbook.save(&invalid_xlsx_path).unwrap();

        let database = BD::sqlite(&database_path).await.unwrap();
        database
            .update_with_stats_from_xlsx(&valid_xlsx_path)
            .await
            .unwrap();
        let error = database
            .update_with_stats_from_xlsx(&invalid_xlsx_path)
            .await
            .unwrap_err();
        assert!(error.contains("expected sheet 'Уязвимости'"));

        let pool = SqlitePool::connect(&format!("sqlite://{}", database_path.display()))
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM bdu_vulnerabilities")
            .fetch_one(&pool)
            .await
            .unwrap();
        let id: String = sqlx::query_scalar("SELECT id FROM bdu_vulnerabilities")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(id, "BDU:2026-0001");
    }
}
