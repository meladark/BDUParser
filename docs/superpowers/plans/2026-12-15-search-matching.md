# SBOM/BDU matching improvements — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Increase explainable SBOM-to-BDU matches with conservative aliases, normalized candidate keys, and safer version comparison while preserving existing exact matches and public APIs.

**Architecture:** Add a shared internal matching module that turns BDU and SBOM records into candidate names and version values. Materialize those candidates in SQLite/PostgreSQL alias tables so indexed SQL can use exact or normalized matches without database-specific string functions; keep raw source fields unchanged. Replace the lossy numeric-only range comparison with a version comparator that supports known formats and refuses to claim a version-aware match for unknown forms. Use BDU `Название ПО` only when no parsed version expression supplies a product name; defer platform-derived aliases until a separate product/platform mapping exists.

**Tech Stack:** Rust 2024, SQLx SQLite/PostgreSQL migrations, CycloneDX `BomComponent`, Calamine BDU parser, existing storage integration tests.

**Spec:** `docs/superpowers/specs/2026-12-15-search-matching-design.md`

## Global Constraints

- The first stage uses aliases and conservative normalization; fuzzy matching is excluded.
- Original BDU and SBOM values remain in `raw_json` and existing columns.
- Existing exact matches must not disappear.
- SQLite and PostgreSQL must produce the same match/no-match classification.
- Existing `full` name-only behavior, JSON/human output, and FFI API remain compatible.
- Unknown version forms must not silently become numeric zero for version-aware matching.
- Existing databases must migrate without losing BDU ranges or cached SBOM documents.

## Review Focus

- Names with punctuation, Unicode dashes, case differences, package separators, and vendor prefixes must produce deterministic keys; test positive and near-name negative cases in the matching unit suite.
- PURLs with namespaces and ecosystems must produce package candidates without turning the entire PURL into a BDU product name; test Cargo/PyPI/Debian-like forms.
- BDU expressions with nested parentheses, comma-containing product lists, `до`, `от ... до`, exact versions, and malformed ranges must preserve valid aliases and reject only the malformed expression; test parser fixtures from the current workbook.
- Version strings such as `2.2.53-2.el7`, `3.118ubuntu5`, `1.02b11`, `7.0(3)I7(6)`, and semver prereleases must not be compared by silently dropping meaningful suffixes; test known/unknown comparator outcomes.
- Alias joins must not duplicate one vulnerability when several candidates match and must remain transactional on BDU/SBOM update failures; test SQLite and PostgreSQL result counts and rollback behavior.

---

### Task 1: Shared candidate and normalization layer

**Files:**
- Create: `src/matching.rs`
- Modify: `src/lib.rs`
- Modify: `src/bdu.rs`
- Test: `src/matching.rs` unit tests and focused BDU parser tests

**Interfaces:**
- Consumes: `bdu::Component`, `bdu::Version`, and CycloneDX `BomComponent`.
- Produces: internal `NameCandidate`, `CandidateSource`, `normalize_name`, `bdu_name_candidates`, `sbom_name_candidates`, and version parsing/comparison types used by storage tasks.

- [ ] **Step 1: Add failing normalization and candidate tests**

Cover literal cases from the spec: case and whitespace normalization, Unicode dash normalization, preservation of meaningful package separators, BDU product/version aliases, `group + name`, and PURL-derived candidates. Assert candidate source labels and literal normalized keys.

- [ ] **Step 2: Run the focused tests red**

Run: `env -u CPPFLAGS cargo test --lib matching::tests`

Expected: compilation/test failure because the matching module and candidate functions do not exist yet.

- [ ] **Step 3: Implement conservative name candidates**

Create the internal module and expose it to `bdu`/storage through `crate` visibility. Normalize with Unicode-aware lowercase/normalization, whitespace collapse, and safe dash unification; preserve raw candidate values and source metadata. Do not remove all punctuation or create substring candidates.

- [ ] **Step 4: Add BDU parser regression cases**

Use current workbook-shaped expressions to assert that aliases survive nested parentheses and comma-containing text while malformed fragments are excluded. Keep the existing `Version` representation and parsing API compatible.

- [ ] **Step 5: Run focused tests green**

Run: `env -u CPPFLAGS cargo test --lib matching::tests bdu::tests`

If Cargo rejects multiple filters, run each filter separately. Expected: all normalization, candidate, and existing parser tests pass.

### Task 2: Materialize alias indexes in SQLite and PostgreSQL

**Files:**
- Modify: `migrations/sqlite/0001_init.sql` or add a new SQLite migration
- Modify: `migrations/postgres/0001_init.sql` or add a new PostgreSQL migration
- Modify: `src/storage/sqlite.rs`
- Modify: `src/storage/postgres.rs`
- Modify: `src/storage/mod.rs`
- Test: `tests/storage_sqlite.rs` and `tests/storage_postgres.rs`

**Interfaces:**
- Consumes: `bdu_name_candidates` and `sbom_name_candidates` from Task 1.
- Produces: alias rows for BDU and SBOM components, indexed by normalized key; storage matching can use exact and normalized candidate joins without changing `StoredBug` or CLI output.

- [ ] **Step 1: Add migration/schema tests**

Add tests that open fresh SQLite/PostgreSQL schemas and verify alias tables, unique constraints, and normalized-key indexes exist. Add a legacy/reopen assertion that existing BDU ranges and cached SBOM rows remain available.

- [ ] **Step 2: Run schema tests red**

Run: `env -u CPPFLAGS cargo test --test storage_sqlite --test storage_postgres`

Expected: the new alias table assertions fail because migrations do not define the tables.

- [ ] **Step 3: Add alias tables and indexes**

Create `bdu_name_aliases` keyed by BDU id and `sbom_component_aliases` keyed by document/component, with raw candidate, normalized key, source, uniqueness, and normalized-key indexes. Use the existing migration conventions and preserve old tables/data.

- [ ] **Step 4: Populate aliases transactionally on BDU upsert**

For each BDU record, delete/rebuild only that record’s aliases in the same transaction as vulnerability JSON and version ranges. Never use vendor-only aliases. Ensure unchanged records still have aliases after migration/backfill.

- [ ] **Step 5: Populate SBOM candidates transactionally on save**

For new and cached SBOM documents, create candidates from `name`, `group + name`, and supported PURL forms. On cache hits, load/rebuild aliases if an older document has no alias rows.

- [ ] **Step 6: Update matching joins without duplicates**

Use `EXISTS` or `DISTINCT` so multiple alias candidates produce one finding per SBOM component/BDU vulnerability. Preserve exact `full` matching semantics and apply version predicates after the alias match.

- [ ] **Step 7: Run storage tests green**

Run: `env -u CPPFLAGS cargo test --test storage_sqlite`

Run: `env -u CPPFLAGS BDU_TEST_DATABASE_URL=postgresql://bdu:bdu@localhost:5438/bdu cargo test --test storage_postgres -- --ignored --nocapture`

Expected: fresh-schema, reopen, rollback, alias positive/negative, and migration tests pass on both adapters.

### Task 3: Replace lossy version comparison with explicit formats

**Files:**
- Modify: `src/matching.rs`
- Modify: `src/storage/sqlite.rs`
- Modify: `src/storage/postgres.rs`
- Modify: migrations if additional parsed version fields are required
- Test: matching unit tests and storage version-range tests

**Interfaces:**
- Consumes: raw SBOM versions, BDU `from/to/only` values, and candidate keys from Tasks 1–2.
- Produces: a shared `VersionMatch`/comparison result used by both storage adapters with the same unknown-format behavior.

- [ ] **Step 1: Add failing comparator tests**

Pin numeric dotted, semver-like prerelease, Debian/RPM suffix, firmware/build-marker, exact-only, open-ended, inclusive upper-bound, and unknown-format cases. Expected values must be literals from the spec examples.

- [ ] **Step 2: Run comparator tests red**

Run: `env -u CPPFLAGS cargo test --lib matching::version_tests`

Expected: failure because the shared comparator does not yet support the specified values.

- [ ] **Step 3: Implement shared comparison**

Parse only recognized schemes into structured values; retain raw strings for exact comparison. Return `Unknown` for unsupported forms rather than mapping nonnumeric tokens to zero. Apply `inclusive` only to the upper bound, preserving existing semantics.

- [ ] **Step 4: Wire both storage adapters to the shared result**

Remove duplicated assumptions based on `version_part(...).unwrap_or_default()` from the matching path. If SQL cannot express a recognized comparator safely, materialize comparable fields during SBOM/BDU writes and keep the query predicates equivalent across SQLite/PostgreSQL.

- [ ] **Step 5: Run version/range regression tests**

Run: `env -u CPPFLAGS cargo test --lib matching::version_tests storage::sqlite::tests`

Run the PostgreSQL ignored storage tests from Task 2. Expected: existing boundary tests and new format cases pass.

### Task 4: Measure corpus improvement and finalize docs

**Files:**
- Create: `tests/search_matching.rs` or a repository script for the offline corpus report
- Modify: `README.md`
- Test: current `extra/bom.json` + `extra/vullist.xlsx` corpus and full regression suite

**Interfaces:**
- Consumes: alias and version matching behavior from Tasks 1–3.
- Produces: repeatable baseline/new-match counts and documented matching rules; no fuzzy results are introduced.

- [ ] **Step 1: Add synthetic positive/negative integration cases**

Cover exact name, normalized name, purl-derived candidate, near-name false positive, exact version, range boundary, and unknown-version cases. Assert one finding where expected and zero where not expected.

- [ ] **Step 2: Add the offline corpus report**

Run the same `extra/bom.json` and current `extra/vullist.xlsx` through the matcher and report component count, exact matches, alias-source matches, normalized matches, version-aware matches, and newly matched component names. Keep the report deterministic and do not gate on an assumed external count without recording the corpus version.

- [ ] **Step 3: Run corpus measurement before/after**

Record the baseline from the existing matcher and the candidate result from the new matcher. Review every newly matched sample category for false positives; do not merge a normalization rule that only increases the count without a safe explanation.

- [ ] **Step 4: Update README matching documentation**

Document exact/normalized aliases, supported PURL candidates, version-aware behavior, unknown-format handling, and that fuzzy matching is not enabled.

- [ ] **Step 5: Run the complete validation set**

Run: `make lint`

Run: `env -u CPPFLAGS BDU_TEST_DATABASE_URL=postgresql://bdu:bdu@localhost:5438/bdu cargo test --all-targets`

Run: `env -u CPPFLAGS BDU_TEST_DATABASE_URL=postgresql://bdu:bdu@localhost:5438/bdu cargo test --test storage_postgres -- --ignored --nocapture`

Run: `env -u CPPFLAGS make ffi-go-test`

Run: `git diff --check`

Expected: all tests and lint pass; old exact matches remain; corpus report is reproducible.

- [ ] **Step 6: Commit**

```bash
git add src/matching.rs src/lib.rs src/bdu.rs src/storage migrations tests README.md docs/superpowers/specs/2026-12-15-search-matching-design.md docs/superpowers/plans/2026-12-15-search-matching.md
git commit -m "feat: improve SBOM and BDU matching"
```
