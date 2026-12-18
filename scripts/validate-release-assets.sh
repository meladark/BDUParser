#!/usr/bin/env bash
set -euo pipefail

repo="${1:?repository is required}"
tag="${2:?release tag is required}"
output_dir="${3:-release-assets}"
version="${tag#v}"
mkdir -p "$output_dir"

for target in aarch64-apple-darwin x86_64-apple-darwin; do
  archive="bdu-${version}-${target}.tar.gz"
  checksum="${archive}.sha256"
  gh release download "$tag" --repo "$repo" \
    --pattern "$archive" --pattern "$checksum" --dir "$output_dir"
  (cd "$output_dir" && shasum -a 256 -c "$(basename "$checksum")")
done
