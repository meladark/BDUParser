CREATE TABLE IF NOT EXISTS bdu_name_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bdu_id TEXT NOT NULL REFERENCES bdu_vulnerabilities(id) ON DELETE CASCADE,
    alias TEXT NOT NULL,
    normalized_alias TEXT NOT NULL,
    source TEXT NOT NULL,
    UNIQUE (bdu_id, normalized_alias, source)
);

CREATE INDEX IF NOT EXISTS idx_bdu_name_aliases_normalized
    ON bdu_name_aliases(normalized_alias);

CREATE TABLE IF NOT EXISTS sbom_component_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    component_id INTEGER NOT NULL REFERENCES sbom_components(id) ON DELETE CASCADE,
    candidate TEXT NOT NULL,
    normalized_candidate TEXT NOT NULL,
    source TEXT NOT NULL,
    UNIQUE (component_id, normalized_candidate, source)
);

CREATE INDEX IF NOT EXISTS idx_sbom_component_aliases_normalized
    ON sbom_component_aliases(normalized_candidate);
