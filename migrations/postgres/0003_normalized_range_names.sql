ALTER TABLE bdu_version_ranges
    ADD COLUMN normalized_name TEXT NOT NULL DEFAULT '';

UPDATE bdu_version_ranges
SET normalized_name = name
WHERE normalized_name = '';

ALTER TABLE bdu_name_aliases
    ADD COLUMN range_id BIGINT REFERENCES bdu_version_ranges(id) ON DELETE CASCADE;

ALTER TABLE bdu_name_aliases
    DROP CONSTRAINT IF EXISTS bdu_name_aliases_bdu_id_normalized_alias_source_key;

ALTER TABLE bdu_name_aliases
    ADD CONSTRAINT bdu_name_aliases_range_normalized_source_key
    UNIQUE (range_id, normalized_alias, source);

CREATE INDEX IF NOT EXISTS idx_bdu_name_aliases_range
    ON bdu_name_aliases(range_id);
