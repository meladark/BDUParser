# GitHub Actions Test Coverage — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add explicit Rust all-target, compile-check, and Go FFI test coverage to GitHub Actions, then open and merge a new PR into `main`.

**Architecture:** Extend the existing single `build` job and reuse its already-working PostgreSQL Compose stack and job-level `BDU_TEST_DATABASE_URL`. Start from the merged `main` state on a new feature branch, add the checks in a stable order, push a new PR, and merge only after the required GitHub check is green.

**Tech Stack:** GitHub Actions, Cargo, Rust, Go/cgo, Docker Compose v2, PostgreSQL, `gh` CLI.

**Spec:** `docs/superpowers/specs/2026-12-12-github-ci-test-coverage-design.md`

## Global Constraints

- Не менять application code, Rust tests, Go tests или Makefile.
- Сохранить `BDU_TEST_DATABASE_URL`, Compose v2, readiness check, `dist/` preparation и unconditional cleanup.
- Добавить `cargo check --all-targets`.
- Добавить `cargo test --all-targets` вместо узкого `cargo test`.
- Добавить `make ffi-go-test`.
- Не добавлять `cargo fmt --check` из-за известного legacy formatting baseline.
- Merge выполняется только после зелёного GitHub Actions run.

## Review Focus

- Existing PostgreSQL setup must remain available to every new check; test: workflow keeps job-level `BDU_TEST_DATABASE_URL` and Compose cleanup.
- `cargo test --all-targets` must include the CLI and integration targets; test: workflow contains the exact command and the GitHub run completes it.
- FFI Go tests must link the Linux release cdylib; test: `make ffi-go-test` runs after the Rust checks in the same Compose-backed job.
- A failure in any new check must still stop the job while cleanup runs; test: cleanup retains `if: always()`.
- The new PR must be based on the merged `main`, not the already-merged historical branch; test: `git merge-base --is-ancestor origin/main HEAD` before push and PR base is `main`.

---

### Task 1: Add explicit CI test coverage

**Files:**
- Modify: `.github/workflows/rust.yml`
- Create: `docs/superpowers/specs/2026-12-12-github-ci-test-coverage-design.md`
- Create: `docs/superpowers/plans/2026-12-12-github-ci-test-coverage.md`

**Interfaces:**
- Consumes: the existing `build` job, PostgreSQL Compose service, `BDU_TEST_DATABASE_URL`, and Makefile target `ffi-go-test`.
- Produces: a workflow whose Rust test phase runs `cargo check --all-targets`, `cargo test test_postgres --verbose`, `cargo test --all-targets --verbose`, and `make ffi-go-test` before unconditional Compose cleanup.

- [ ] **Step 1: Create a feature branch from merged `origin/main`.**

  Fetch `origin/main`, verify the current `origin/main` contains merge commit `dab42ef`, then create and switch to `ci-add-test-coverage` from `origin/main`.

- [ ] **Step 2: Update the workflow.**

  Insert `cargo check --all-targets` after `cargo build`. Replace the existing full-test command with `cargo test --all-targets --verbose`. Add `make ffi-go-test` after Rust tests. Leave Compose startup, readiness, database environment, `dist` preparation, targeted PostgreSQL test, and `if: always()` cleanup unchanged.

- [ ] **Step 3: Validate the workflow locally.**

  Run YAML parsing, assert the three new commands exist, assert no `cargo fmt` gate was added, and run `git diff --check`.

- [ ] **Step 4: Run local targeted checks.**

  Run `cargo check --all-targets`, `cargo test --all-targets` with the project PostgreSQL setup when available, and `make ffi-go-test`. Capture any environment-only failure separately; do not alter application code to satisfy CI wiring.

- [ ] **Step 5: Commit the CI changes.**

  ```bash
  git add .github/workflows/rust.yml docs/superpowers/specs/2026-12-12-github-ci-test-coverage-design.md docs/superpowers/plans/2026-12-12-github-ci-test-coverage.md
  git commit -m "ci: expand Rust and FFI test coverage"
  ```

### Task 2: Open, verify, and merge the new PR

**Files:**
- Verify: current branch and new GitHub PR

**Interfaces:**
- Consumes: Task 1 commit on branch `ci-add-test-coverage`.
- Produces: a merged PR targeting `main` with successful `build` check.

- [ ] **Step 1: Push and create the PR.**

  Push `ci-add-test-coverage`, create a PR against `main` with a summary of the three new checks and local/CI validation expectations.

- [ ] **Step 2: Wait for and inspect the required check.**

  Use `gh run watch` or GitHub's check-suite event listener. The `build` check must pass all Rust and FFI steps, including cleanup.

- [ ] **Step 3: Merge the PR.**

  After the required check is green and the PR is mergeable, run `gh pr merge <number> --squash --delete-branch=false`.

- [ ] **Step 4: Verify the merge.**

  Confirm PR state `MERGED`, record merge commit, fetch `origin/main`, and verify the working tree has no tracked changes. Leave the pre-existing `.DS_Store` untracked.
