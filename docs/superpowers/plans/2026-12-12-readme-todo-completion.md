# README TODO completion — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Tasks are implemented and reviewed one at a time.

**Goal:** Close the concrete README TODO cases with tested parser, report, migration, security, parallelization, and documentation changes.

**Architecture:** Keep the existing public facade and storage transactions. Extract pure BDU range parsing, add TXT through the existing report layer, and parallelize only independent CPU/output work. Migration and security coverage remain integration tests around existing interfaces.

**Tech Stack:** Rust, Tokio, Rayon, SQLx, PostgreSQL, SQLite, Rust integration tests, Go FFI tests.

**Spec:** `docs/superpowers/specs/2026-12-12-readme-todo-completion.md`

## Global Constraints

- No C ABI or Go API shape changes.
- No parallel writes inside one SQLite/PostgreSQL transaction.
- No removal of legacy PostgreSQL tables during migration.
- TXT output is UTF-8 and written as `<prefix>.txt`.
- Report failures preserve already-created artifact paths.
- Migration test is explicit `--ignored` coverage requiring `BDU_TEST_DATABASE_URL`.

## Review Focus

- BDU cells with multiple comma-separated ranges must preserve source order and independent bounds.
- Open-ended and exclusive ranges must not become unconditional matches.
- TXT/HTML output must escape untrusted vulnerability and component text.
- Parallel report failures must retain partial artifact information and avoid duplicate writes.
- Legacy migration must preserve old tables and remain idempotent on a second open.

---

### Task 1: Extract and fix BDU version-range parsing

**Files:** `src/bdu.rs`, parser unit/integration tests.

**Produces:** a pure range parser used by `xlsx_parser`, plus regression tests for `BDU:2023-02954`, `BDU:2023-02983`, multiple ranges, open-ended bounds, and malformed cells.

- [ ] Write failing tests against the parser seam for all range forms and the two known records.
- [ ] Run the focused tests and observe failures caused by the current regexp behavior.
- [ ] Implement the parser with explicit range-form handling; preserve `from`, `to`, `only`, `inclusive`, `name`, and source order.
- [ ] Run focused tests, existing BDU/report tests, and `cargo check --all-targets`.
- [ ] Commit `fix: harden BDU version range parsing`.

### Task 2: Add TXT reports and CLI artifacts

**Files:** `src/lib.rs`, `src/bin/bdu.rs`, `src/bin/bdu/output.rs`, `tests/cli.rs`, report tests.

**Produces:** `get_txt(&[Bugs], &str) -> Result<(), String>` or equivalent existing-style API, CLI TXT artifact, and escaped deterministic text output.

- [ ] Write failing report and CLI tests requiring `report.txt`, its content, and JSON artifact listing.
- [ ] Implement TXT generation through the existing report data path; escape/normalize fields consistently.
- [ ] Add TXT to report artifact tracking and human/JSON output.
- [ ] Run report/CLI tests and full non-PostgreSQL Rust tests.
- [ ] Commit `feat: add TXT vulnerability reports`.

### Task 3: Parallelize independent parsing and report generation

**Files:** `src/bdu.rs`, `src/bin/bdu.rs`, report helpers/tests, possibly `Cargo.toml` only if an existing dependency cannot be reused.

**Produces:** deterministic parallel CPU/output paths without concurrent DB transaction writes.

- [ ] Add tests for deterministic XLSX row order and report artifact/error behavior.
- [ ] Use Rayon for independent XLSX row parsing while collecting by original row index.
- [ ] Use blocking worker tasks or Rayon for independent PDF/XLSX/HTML/TXT generation, preserving artifact order and partial-failure reporting.
- [ ] Run focused tests, full Rust tests, and FFI report tests.
- [ ] Commit `perf: parallelize independent parsing and reports`.

### Task 4: Enable PostgreSQL migration coverage

**Files:** `tests/storage_postgres.rs`, migration helpers/fixtures if needed, `.github/workflows/rust.yml`.

**Produces:** explicit legacy migration test that creates isolated legacy data, verifies normalized data and legacy-table preservation, then cleans up.

- [ ] Write the ignored integration test first and run it against the configured PostgreSQL service to observe the current gap.
- [ ] Implement fixture setup/cleanup without changing production migration semantics.
- [ ] Assert BDU records, ranges, SBOM documents/components, legacy table existence, and idempotent reopen.
- [ ] Add CI command `cargo test --test storage_postgres -- --ignored --nocapture` after the existing database setup.
- [ ] Run the explicit migration test and relevant Rust tests.
- [ ] Commit `test: cover legacy PostgreSQL migration`.

### Task 5: Focused security and robustness audit fixes

**Files:** affected parser/storage/report files and focused tests.

**Produces:** regression coverage for SQL injection, malformed XLSX cells, report parent directories, and escaping/partial failures; minimal fixes only where tests demonstrate a defect.

- [ ] Write one failing regression at each concrete seam before changing production code.
- [ ] Verify parameterized storage rejects no valid input while preserving schema under malicious names.
- [ ] Make malformed optional cells non-panicking where the audit demonstrates a reachable panic.
- [ ] Ensure report prefixes create required parent directories and output escaping remains safe.
- [ ] Run focused and full checks; commit `fix: close parser and report audit gaps`.

### Task 6: Rewrite README TODO/Plan and final verification

**Files:** `README.md`, all changed files.

**Produces:** accurate checklist and final evidence.

- [ ] Replace stale TODO/Plan checkboxes with implemented statuses and concrete future backlog.
- [ ] Document TXT report, migration test command, safe parallelization boundaries, and focused audit scope.
- [ ] Run `cargo check --all-targets`, `cargo test --all-targets`, explicit ignored migration test, `make ffi-go-test`, and `make docker-test`.
- [ ] Run `git diff --check`, review generated artifacts, and commit `docs: refresh README TODO and plan`.
