# BDU CLI, CycloneDX converter, and SQLite Implementation Plan

**Goal:** Add a Rust CLI, replace the external CycloneDX process with an in-process XML/JSON converter for CycloneDX 1.0–1.7, and make SQLite the default storage backend while preserving PostgreSQL compatibility.

**Architecture:** A shared converter module parses XML/JSON into a search-oriented normalized BOM model. A storage facade selects SQLite or PostgreSQL. The existing `BD` API remains a compatibility facade, and the CLI and FFI use the same library entry points.

**Tech Stack:** Rust, Tokio, SQLx, SQLite, PostgreSQL, CycloneDX Rust models, quick-xml, Clap, Streebog-256.

**Spec:** Approved design in the conversation preceding this plan.

## Global Constraints

- Support CycloneDX 1.0–1.7 in XML and JSON.
- Require `bomFormat`, `specVersion`, and component `name`; warn for optional fields that are not needed for search.
- Never modify source SBOM files.
- Use Streebog-256 for SBOM hashes.
- Default CLI database is `bdu.sqlite`.
- Preserve existing PostgreSQL-oriented Rust API and C ABI.
- Preserve legacy PostgreSQL tables during migration.
- BDU update is additive/upsert; stale records are not deleted.

## Review Focus

1. Legacy CycloneDX XML namespaces and nested components.
2. Components without versions or PURLs.
3. Conversion to an older version when optional fields are unavailable.
4. Migration of existing PostgreSQL tables without data loss.
5. Reuse of an SBOM with the same Streebog-256 hash.

### Task 1: Converter model and dependencies

**Files:** `Cargo.toml`, `src/cyclonedx/{mod.rs,model.rs,error.rs}`, `src/lib.rs`, `tests/cyclonedx_model.rs`.

- Add converter/storage/CLI dependencies.
- Define `BomFormat`, `SpecVersion`, `BomComponent`, `ParsedBom`, `ConversionResult`, warnings, and errors.
- Export the converter module and test format/version parsing.
- Verify with `cargo test --test cyclonedx_model`.

### Task 2: Modern CycloneDX parsing

**Files:** `src/cyclonedx/modern.rs`, `src/cyclonedx/mod.rs`, modern fixtures, `tests/cyclonedx_modern.rs`.

- Parse CycloneDX 1.3–1.7 XML/JSON using the Rust CycloneDX library.
- Extract root and metadata components recursively, deduplicating by reference and component identity.
- Cover components without version/PURL and all modern versions.

### Task 3: Legacy parsing and conversion

**Files:** `src/cyclonedx/{legacy,json,xml}.rs`, fixtures for 1.0–1.2, `tests/cyclonedx_conversion.rs`.

- Parse legacy JSON with `serde_json::Value` and XML with namespace-aware `quick-xml`.
- Implement `parse_bytes`, `parse_path`, and `convert_bytes`.
- Support XML↔JSON, input/output autodetection, target versions, warnings for optional loss, and errors for missing required fields.
- Never rewrite the input file.

### Task 4: Storage facade and SQLite

**Files:** `src/storage/{mod,sqlite}.rs`, `migrations/sqlite/0001_init.sql`, `tests/storage_sqlite.rs`.

- Define `DatabaseConfig` and storage operations for BDU/SBOM data.
- Create normalized SQLite schema with raw BDU/SBOM, component ranges, hashes, and migrations.
- Use Streebog-256 and deduplicate repeated SBOM loads.
- Test transactions and cache behavior without Docker.

### Task 5: PostgreSQL backend and legacy migration

**Files:** `src/storage/{postgres,postgres_migration}.rs`, PostgreSQL migration SQL, legacy fixture, `tests/storage_postgres.rs`.

- Add PostgreSQL implementation of the storage facade.
- Detect new versus legacy schema using `information_schema`.
- Migrate `BDU`, `components`, `SBOM_raw`, `sbom_components`, `platform`, and `BDU_platform` while retaining legacy tables.
- Test against `BDU_TEST_DATABASE_URL`.

### Task 6: Refactor `BD` to use the converter and storage

**Files:** `src/bd.rs`, `src/lib.rs`, current tests, `tests/bd_sqlite.rs`.

- Add SQLite and universal database constructors while preserving `BD::new`, `find`, and `update`.
- Replace both external `cyclonedx` invocations with the in-process converter.
- Remove input mutation and preserve hashes.
- Implement BDU upsert and SQLite search tests for full and version-aware matching.

### Task 7: CLI

**Files:** `src/bin/bdu.rs`, `Cargo.toml`, `tests/cli.rs`.

- Add `version`, `convert`, `update`, `scan`, and `report` commands.
- Default to `bdu.sqlite`; accept SQLite paths and PostgreSQL URLs.
- Support stdin/stdout, autodetection, target versions, `--full`, text/JSON results, warnings on stderr, and stable exit codes.

### Task 8: FFI and Go wrappers

**Files:** `ffi/src/lib.rs`, `ffi/bdu_parser_ffi.h`, `ffi/go/ffi.go`, Go tests.

- Preserve existing PostgreSQL C symbols.
- Add universal database URL and SQLite wrappers.
- Verify update, scan, and report JSON responses with `make ffi-go-test`.

### Task 9: Build and documentation cleanup

**Files:** `README.md`, `Makefile`, `Dockerfile.test`, `docker-compose.yml` as needed.

- Remove CycloneDX binary download and external invocation instructions.
- Document CLI, SQLite defaults, PostgreSQL migration, supported versions, and FFI usage.
- Keep PostgreSQL Docker setup for integration tests.

### Task 10: Full verification

- Run formatting, check, clippy, all Rust tests, SQLite tests, PostgreSQL migration tests, CLI tests, FFI Go tests, and Docker regressions.
- Confirm no external CycloneDX process or download remains.
