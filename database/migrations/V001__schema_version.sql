-- Tracks which migration scripts have already been applied. Run on every deployment: must stay
-- idempotent.
CREATE TABLE IF NOT EXISTS schema_version
(
    script_name    varchar(255) NOT NULL CONSTRAINT pk_schema_version PRIMARY KEY,
    applied_at_utc timestamptz  NOT NULL DEFAULT clock_timestamp()
);
