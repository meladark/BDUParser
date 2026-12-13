# `make lint` design

## Intent

Provide one deterministic local lint command that catches formatting and
compiler-quality issues across the Rust parser, the Rust FFI crate, and the Go
FFI tests. The command must fail on newly introduced findings instead of
printing a large legacy warning list that developers learn to ignore.

## Goals

- Make `make lint` available from the repository root.
- Require Rust formatting for both Rust crates.
- Run Clippy on all Rust targets with warnings treated as errors.
- Check Go formatting and run `go vet` for the FFI test package.
- Fix the existing Rust and Go lint findings so the strict command passes.
- Keep the existing public APIs, build targets, and test behavior unchanged.

## Non-goals

- Add a new formatter or linter dependency.
- Change CI behavior beyond making the new target available for reuse.
- Rework generated CycloneDX model code beyond the changes needed for the
  selected lint rules.
- Add a separate lint policy for documentation prose or shell scripts.

## Constraints

- The main crate and `ffi/` are separate Cargo packages.
- Existing tests and FFI compatibility are part of the acceptance criteria.
- Formatting changes are expected across files currently rejected by
  `cargo fmt --all -- --check`.
- The lint target must not require PostgreSQL or report-generation fixtures.

## Approaches considered

1. **Strict baseline cleanup — selected.** Format all Rust sources, fix the
   Clippy findings in the application, tests, and generated model boundary,
   then run strict Clippy for both Rust packages plus Go formatting and vetting.
   This gives one reliable gate and removes the current warning debt.
2. **Suppress the current baseline.** Add broad `allow` attributes and make
   `make lint` pass immediately. This would hide the same warnings in future
   changes and was rejected.
3. **Partial lint gate.** Enable only formatting and a subset of Clippy rules,
   leaving the rest for later. This would make the command green while still
   allowing known quality regressions and was rejected.

## Planned implementation

- Add reusable Make variables/targets for the root Rust crate, `ffi/`, and
  `ffi/go` checks.
- Add `lint` to `.PHONY` and the `help` output.
- Apply `cargo fmt` to the affected Rust files, then address Clippy findings
  without broad suppressions.
- Format Go files with `gofmt` and fix any `go vet` findings.
- Run focused tests for changed logic, the full Rust test suite where the
  PostgreSQL service is available, FFI Go tests, and the final `make lint`.

## Acceptance criteria

- `make lint` exits with status 0 on a clean checkout.
- `cargo fmt --all -- --check` and the FFI formatter check pass.
- Strict Clippy passes for the main and FFI Cargo packages.
- `gofmt` reports no files and `go vet ./...` passes in `ffi/go`.
- Existing Rust, PostgreSQL migration, and FFI tests remain green.
