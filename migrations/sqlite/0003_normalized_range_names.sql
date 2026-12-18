ALTER TABLE bdu_version_ranges
    ADD COLUMN normalized_name TEXT NOT NULL DEFAULT '';

UPDATE bdu_version_ranges
SET normalized_name = name
WHERE normalized_name = '';

PRAGMA foreign_keys = OFF;
ALTER TABLE bdu_name_aliases RENAME TO bdu_name_aliases_old;
CREATE TABLE bdu_name_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bdu_id TEXT NOT NULL REFERENCES bdu_vulnerabilities(id) ON DELETE CASCADE,
    range_id INTEGER REFERENCES bdu_version_ranges(id) ON DELETE CASCADE,
    alias TEXT NOT NULL,
    normalized_alias TEXT NOT NULL,
    source TEXT NOT NULL,
    UNIQUE (range_id, normalized_alias, source)
);
INSERT INTO bdu_name_aliases (id, bdu_id, alias, normalized_alias, source)
SELECT id, bdu_id, alias, normalized_alias, source FROM bdu_name_aliases_old;
DROP TABLE bdu_name_aliases_old;
PRAGMA foreign_keys = ON;

CREATE INDEX IF NOT EXISTS idx_bdu_name_aliases_range
    ON bdu_name_aliases(range_id);

CREATE INDEX IF NOT EXISTS idx_bdu_name_aliases_normalized
    ON bdu_name_aliases(normalized_alias);
