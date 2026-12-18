# macOS Homebrew installation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Publish native macOS `bdu` binaries through GitHub Releases and a private-to-this-project Homebrew tap, with one stable per-user SQLite database.

**Architecture:** The main repository builds arm64 and Intel macOS archives on `v*` tags and dispatches only published releases to `meladark/homebrew-bdu` through a GitHub App. The tap verifies release assets and commits an architecture-aware formula directly to its `main` branch.

**Tech Stack:** Rust, Clap, GitHub Actions, GitHub Releases, Homebrew Ruby formula, GitHub App installation tokens.

**Spec:** `docs/superpowers/specs/2026-02-20-macos-homebrew-install-design.md`

## Global Constraints

- The default macOS database path is `~/Library/Application Support/BDUParser/bdu.sqlite`.
- Explicit `--database` paths and PostgreSQL URLs remain supported.
- Tap updates happen only from `release.published`, never from pull requests or pushes to the main repository.
- Formula updates are direct commits to `meladark/homebrew-bdu:main`; no formula PR is created.
- The GitHub App is installed only on `meladark/homebrew-bdu` and has `Contents: Read and write` plus `Metadata: Read`.
- Release artifacts must be verified by SHA-256 before the formula is committed.

## Review Focus

- A first-run macOS install with no Application Support directory creates the parent directory and one reusable database.
- An explicit relative SQLite path still resolves exactly where the user requested instead of being redirected to Application Support.
- A PostgreSQL URL is not treated as a local filename.
- A release with one missing or mismatched architecture asset fails before changing the tap formula.
- A scoped release tag and architecture-specific formula produce the correct URL/checksum on both Apple Silicon and Intel.

---

### Task 1: Stable default database path

**Files:**
- Modify: `src/bd.rs` (`BD::sqlite` and path helper)
- Modify: `src/bin/bdu.rs:49-76` (CLI defaults)
- Test: `tests/cli.rs` or a new focused path test
- Modify: `README.md` (CLI installation/database documentation)

**Interfaces:**
- Produce `pub fn default_sqlite_path() -> PathBuf` with macOS Application Support behavior.
- `BD::sqlite` creates the parent directory before opening SQLite.
- CLI command defaults use the resolved path rather than the literal `bdu.sqlite`.

- [ ] **Step 1: Add failing path tests**

Assert the macOS default ends in `Library/Application Support/BDUParser/bdu.sqlite`, explicit `sqlite://` and plain explicit paths remain unchanged, and opening a nested database creates its parent directory.

- [ ] **Step 2: Run focused tests and verify failure**

Run: `env -u CPPFLAGS cargo test --test cli` and the focused path test. Expected: the default remains `bdu.sqlite` or the parent directory is absent.

- [ ] **Step 3: Implement the path helper and directory creation**

Use `HOME` on macOS with `Library/Application Support/BDUParser`; keep the current relative fallback on non-macOS targets. Create only the selected SQLite parent directory, never for PostgreSQL URLs.

- [ ] **Step 4: Run focused tests and CLI checks**

Run: `env -u CPPFLAGS cargo test --test cli` and `env -u CPPFLAGS cargo test --test bd_sqlite`. Expected: all pass.

- [ ] **Step 5: Update README**

Document `brew tap meladark/bdu`, `brew install bdu`, the default database location, and `--database` overrides.

- [ ] **Step 6: Commit**

```bash
git add src/bd.rs src/bin/bdu.rs tests/cli.rs tests/bd_sqlite.rs README.md
git commit -m "feat: use stable macOS database path"
```

### Task 2: macOS release artifacts

**Files:**
- Create: `.github/workflows/release.yml`
- Modify: `README.md` (release/install notes if needed)

**Interfaces:**
- Tag trigger: `push.tags: v*`.
- Assets: `bdu-${version}-aarch64-apple-darwin.tar.gz`, `bdu-${version}-x86_64-apple-darwin.tar.gz`, and matching `.sha256` files.
- The workflow creates or updates the GitHub Release for the exact tag.

- [ ] **Step 1: Add workflow validation fixtures/checks**

Add shell validation in the workflow for archive names, binary presence, executable mode, and checksum generation.

- [ ] **Step 2: Implement arm64 and Intel build jobs**

Use native macOS runners, build `cargo build --release --bin bdu`, package only the `bdu` binary, calculate SHA-256, and upload artifacts to the tag release.

- [ ] **Step 3: Validate workflow syntax and local packaging logic**

Run YAML parsing plus local `tar`/`shasum -a 256` smoke commands against a built binary. Expected: both archive names and checksums are reproducible.

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/release.yml README.md
git commit -m "ci: publish macOS CLI release assets"
```

### Task 3: GitHub App release dispatch

**Files:**
- Create: `.github/workflows/dispatch-homebrew.yml`
- Create: `scripts/validate-release-assets.sh`
- Modify: `README.md` (App secret setup)

**Interfaces:**
- Trigger: `release.types: [published]`.
- Secrets: `HOMEBREW_APP_ID`, `HOMEBREW_APP_PRIVATE_KEY`.
- Dispatch event: `bdu_release_published` with `release_tag` and release ID.

- [ ] **Step 1: Add asset-validation script tests**

Test that the script accepts both required architecture archives/checksums and rejects a missing asset or checksum mismatch without changing any file.

- [ ] **Step 2: Implement App token and dispatch workflow**

Use `actions/create-github-app-token@v1` scoped to owner `meladark` and repository `homebrew-bdu`; validate assets from the published release; send `repository_dispatch` with the exact tag.

- [ ] **Step 3: Document setup**

Document App permissions, repository installation, required secret names, and the fact that dispatch is release-only.

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/dispatch-homebrew.yml scripts/validate-release-assets.sh README.md
git commit -m "ci: dispatch published releases to Homebrew tap"
```

### Task 4: GitHub-hosted Homebrew tap

**Files in new repository `meladark/homebrew-bdu`:**
- Create: `Formula/bdu.rb`
- Create: `.github/workflows/update-formula.yml`
- Create: `README.md`

**Interfaces:**
- Dispatch trigger: `repository_dispatch` event `bdu_release_published`.
- Payload: `release_tag`.
- Formula class: `Bdu` with arm64/Intel URLs and checksums, `bin.install "bdu"`, and `bdu version` smoke test.

- [ ] **Step 1: Create the public GitHub repository**

Create `meladark/homebrew-bdu` with `main` as default branch and initialize README.

- [ ] **Step 2: Add a formula fixture and validation**

Use a known release tag fixture to assert both architecture URLs, version, checksum fields, and the macOS Application Support behavior through `bdu version`/formula test.

- [ ] **Step 3: Implement release-only formula update workflow**

Check out `main`, resolve the exact main-repository release assets, download and verify both checksums, generate `Formula/bdu.rb`, run `ruby -c`, then commit directly to `main`. Exit before commit on any missing asset or mismatch.

- [ ] **Step 4: Add tap README**

Document tap/install/upgrade commands, supported architectures, default database path, and release-only automation.

- [ ] **Step 5: Commit and push tap**

```bash
git add Formula/bdu.rb .github/workflows/update-formula.yml README.md
git commit -m "feat: add GitHub Homebrew tap"
git push origin main
```

### Task 5: End-to-end verification

**Files:**
- Modify: `README.md` only if verification exposes documentation drift

- [ ] **Step 1: Run repository checks**

Run: `make lint`, `env -u CPPFLAGS cargo test --all-targets`, and `env -u CPPFLAGS make ffi-go-test`.

- [ ] **Step 2: Validate release workflow on a disposable tag/release**

Confirm exactly two macOS archives and checksums are published and the dispatch workflow runs only after the release becomes `published`.

- [ ] **Step 3: Validate tap update**

Confirm the tap downloads both assets, verifies hashes, commits formula changes directly to `main`, and creates no pull request.

- [ ] **Step 4: Validate Homebrew install**

Run on macOS:

```bash
brew tap meladark/bdu
brew install bdu
bdu version
bdu update
```

- [ ] **Step 5: Final diff/status check and commit any docs correction**

Run: `git diff --check` and verify the main repository and tap repository have clean working trees.
