# GitHub Actions CI Fix — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make PR #4's GitHub Actions `build` check run successfully on the current GitHub-hosted runner and merge the PR into `main`.

**Architecture:** Keep the existing Compose-based PostgreSQL setup and Rust test sequence. Update the workflow to use Docker Compose v2, wait for PostgreSQL readiness through the container's `pg_isready`, expose the existing database URL to Rust tests, and always tear the stack down.

**Tech Stack:** GitHub Actions, Docker Compose v2, PostgreSQL, Cargo, Rust.

**Spec:** `docs/superpowers/specs/2026-12-11-github-ci-design.md`

## Global Constraints

- Изменить только `.github/workflows/rust.yml` до merge; application code and test logic remain unchanged.
- Использовать установленный Docker Compose v2 через `docker compose`.
- Передать `BDU_TEST_DATABASE_URL=postgresql://bdu:bdu@localhost:5438/bdu`.
- Не менять required-check name `build`.
- Всегда останавливать Compose в cleanup step.

## Review Focus

- Runner without the legacy `docker-compose` binary: workflow must invoke only `docker compose`.
- PostgreSQL still starting when tests begin: readiness must poll port 5433 inside the service before Cargo tests.
- Test process without database environment: `BDU_TEST_DATABASE_URL` must be job/step-visible for both targeted and full tests.
- Failing build or test before cleanup: the cleanup step must have `if: always()` and use Compose v2.
- Workflow syntax regressions: YAML must parse and the `build` job must retain checkout, build, test, and cleanup steps.

---

### Task 1: Fix and validate GitHub Actions workflow

**Files:**
- Modify: `.github/workflows/rust.yml`
- Test: local YAML parse and workflow-content assertions

**Interfaces:**
- Consumes: existing `docker-compose.yml` service `postgresql`, host port `5438`, container PostgreSQL port `5433`, and Rust test variable `BDU_TEST_DATABASE_URL`.
- Produces: a `build` job that runs on `ubuntu-latest`, uses `actions/checkout@v4`, starts Compose with `docker compose`, waits for `pg_isready`, runs Cargo commands with the database URL, and cleans up with `if: always()`.

- [ ] **Step 1: Capture the failing workflow behavior.**

  Evidence already collected from GitHub run `48846815730`: the `Start containers` step exits `127` with `docker-compose: command not found`. Keep this as the regression reason for the workflow change.

- [ ] **Step 2: Update `.github/workflows/rust.yml`.**

  Change only the workflow:

  - replace `actions/checkout@v3` with `actions/checkout@v4`;
  - use `docker compose -f docker-compose.yml up -d`;
  - add a bounded readiness loop using `docker compose exec -T postgresql pg_isready -U bdu -d bdu -p 5433`, failing after a finite number of attempts;
  - set job environment `BDU_TEST_DATABASE_URL: postgresql://bdu:bdu@localhost:5438/bdu`;
  - keep `cargo build --verbose`, targeted `cargo test test_postgres --verbose`, and full `cargo test --verbose`;
  - use `docker compose -f docker-compose.yml down` in the existing `if: always()` cleanup step.

- [ ] **Step 3: Validate workflow syntax and required content locally.**

  Run:

  ```bash
  ruby -e 'require "yaml"; YAML.load_file(".github/workflows/rust.yml"); puts "YAML OK"'
  grep -q 'docker compose' .github/workflows/rust.yml
  ! grep -q 'docker-compose' .github/workflows/rust.yml
  grep -q 'BDU_TEST_DATABASE_URL: postgresql://bdu:bdu@localhost:5438/bdu' .github/workflows/rust.yml
  grep -q 'if: always()' .github/workflows/rust.yml
  ```

  Expected: YAML parses, all required assertions succeed, and no legacy `docker-compose` command remains.

- [ ] **Step 4: Run the relevant local regression.**

  Run:

  ```bash
  docker compose -f docker-compose.yml up -d
  BDU_TEST_DATABASE_URL=postgresql://bdu:bdu@localhost:5438/bdu cargo test test_postgres --verbose
  docker compose -f docker-compose.yml down
  ```

  Expected: targeted PostgreSQL test passes and the Compose stack stops cleanly. If the test command fails, stop the stack with `docker compose ... down` before diagnosing.

- [ ] **Step 5: Commit the workflow fix.**

  ```bash
  git add .github/workflows/rust.yml
  git commit -m "ci: use Docker Compose v2 in GitHub Actions"
  ```

### Task 2: Push, verify PR checks, and merge

**Files:**
- Verify: current branch and PR #4

**Interfaces:**
- Consumes: commit from Task 1 and PR #4 targeting `main`.
- Produces: green required `build` check and merged PR #4.

- [ ] **Step 1: Push the committed workflow fix.**

  ```bash
  git push origin sca-sync-ffi
  ```

- [ ] **Step 2: Inspect the new GitHub Actions run.**

  Use authenticated `gh` commands to inspect PR #4 and its checks. Wait for the run using GitHub's event mechanism rather than polling in a loop. The required `build` check must finish successfully.

- [ ] **Step 3: Merge PR #4 into `main`.**

  After `build` is green and PR is mergeable, run:

  ```bash
  gh pr merge 4 --squash --delete-branch=false
  ```

  Use the repository's existing merge policy if GitHub rejects the selected method.

- [ ] **Step 4: Verify the merge result.**

  ```bash
  gh pr view 4 --json state,mergedAt,mergeCommit,url
  git fetch origin main
  git status --short
  ```

  Expected: PR state is `MERGED`; local worktree contains only the pre-existing untracked `.DS_Store`; no workflow changes remain uncommitted.
