# macOS Homebrew installation design

## Intent

Make the `bdu` CLI easy to install globally on macOS through a GitHub-hosted
Homebrew tap, while keeping one stable per-user SQLite database instead of
creating `bdu.sqlite` in the caller's current directory.

## Goals

- Install with `brew tap meladark/bdu && brew install bdu`.
- Support Apple Silicon and Intel macOS releases.
- Store the default macOS database at `~/Library/Application Support/BDUParser/bdu.sqlite`.
- Preserve `--database` for explicit SQLite paths and PostgreSQL URLs.
- Update the tap only after a published GitHub Release, by direct commit to the
  tap `main` branch; no pull request is created for formula updates.
- Authenticate cross-repository dispatches with a GitHub App installed only on
  `meladark/homebrew-bdu`.

## Non-goals

- Publishing the formula to the central Homebrew repository.
- Changing the database schema or matching behavior.
- Providing Windows/Linux package managers in this change.

## Architecture

The main repository owns release artifacts and a `release.published` workflow.
Tag builds produce native macOS tarballs and SHA-256 files; the published
release workflow validates those assets and sends a `repository_dispatch` to
`meladark/homebrew-bdu` using a GitHub App token.

The tap repository owns `Formula/bdu.rb` and a dispatch workflow. It downloads
the exact assets for the supplied release tag, verifies their checksums, writes
the architecture-specific formula, and commits directly to `main`.

## Operational setup

The GitHub App needs `Contents: Read and write` and `Metadata: Read`, installed
only on `meladark/homebrew-bdu`. The main repository stores the App ID and
private key as `HOMEBREW_APP_ID` and `HOMEBREW_APP_PRIVATE_KEY` Actions secrets.

## Open follow-up

The first release after this change must be published with the release workflow
so the tap receives a real tag, asset URLs, and checksums. The App secrets and
installation are repository-owner configuration, not source-controlled data.
