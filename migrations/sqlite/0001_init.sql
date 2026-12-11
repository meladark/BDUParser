CREATE TABLE IF NOT EXISTS bdu_vulnerabilities (
    id TEXT PRIMARY KEY NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bdu_version_ranges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bdu_id TEXT NOT NULL REFERENCES bdu_vulnerabilities(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    from_version TEXT,
    to_version TEXT,
    only_version TEXT,
    inclusive INTEGER NOT NULL DEFAULT 0,
    from_major INTEGER NOT NULL DEFAULT 0,
    from_minor INTEGER NOT NULL DEFAULT 0,
    from_patch INTEGER NOT NULL DEFAULT 0,
    to_major INTEGER NOT NULL DEFAULT 0,
    to_minor INTEGER NOT NULL DEFAULT 0,
    to_patch INTEGER NOT NULL DEFAULT 0,
    UNIQUE (bdu_id, name, from_version, to_version, only_version)
);

CREATE INDEX IF NOT EXISTS idx_bdu_version_ranges_name
    ON bdu_version_ranges(name);

CREATE TABLE IF NOT EXISTS sbom_documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    content_hash TEXT NOT NULL UNIQUE,
    spec_version TEXT NOT NULL,
    source_bytes BLOB NOT NULL,
    normalized_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sbom_components (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id INTEGER NOT NULL REFERENCES sbom_documents(id) ON DELETE CASCADE,
    bom_ref TEXT,
    group_name TEXT,
    name TEXT NOT NULL,
    version TEXT,
    purl TEXT,
    raw_json TEXT NOT NULL,
    major INTEGER NOT NULL DEFAULT 0,
    minor INTEGER NOT NULL DEFAULT 0,
    patch INTEGER NOT NULL DEFAULT 0,
    UNIQUE (document_id, name, version, purl)
);

CREATE INDEX IF NOT EXISTS idx_sbom_components_name
    ON sbom_components(name);

CREATE INDEX IF NOT EXISTS idx_sbom_components_document
    ON sbom_components(document_id);
