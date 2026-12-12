# GitHub Actions Test Coverage — краткий дизайн

## Intent

Расширить существующий required CI job после успешного восстановления Compose:
проверять не только Rust build/test, но и все актуальные test targets, compile
check и Go FFI API.

## Selected approach

Расширить текущий `build` job, сохранив один PostgreSQL Compose stack и один
required check. Добавить:

- `cargo check --all-targets`;
- `cargo test --all-targets` вместо узкого `cargo test`;
- `make ffi-go-test` после Rust tests.

`cargo fmt --check` не добавляется: текущий repository baseline содержит
legacy formatting diffs в `src/lib.rs` и `src/test/mod.rs`, поэтому такой gate
будет блокировать PR независимо от этой задачи.

## Constraints

- Не менять application code, Rust tests, Go tests или Makefile.
- Сохранить `BDU_TEST_DATABASE_URL`, Compose v2, readiness check, `dist/`
  preparation и unconditional cleanup.
- FFI tests используют тот же PostgreSQL и тот же job-level database URL.
- Merge выполняется только после зелёного GitHub Actions run.

## Acceptance criteria

- Workflow запускает `cargo check --all-targets`.
- Workflow запускает `cargo test --all-targets`.
- Workflow запускает `make ffi-go-test`.
- Existing PostgreSQL targeted test and cleanup remain present.
- GitHub Actions run passes all steps, then a PR targeting `main` is merged.
