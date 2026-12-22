#!/usr/bin/env bash
# Applies pending migrations from ./migrations against PostgreSQL, in order, tracking what has
# already run in schema_version. Safe to re-run: already-applied scripts are skipped. Each script
# and its schema_version row are committed together: a failed script leaves nothing behind.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MIGRATIONS_DIR="$SCRIPT_DIR/migrations"

export PGHOST="${AUTHSPE_DB_HOST:?Set AUTHSPE_DB_HOST, e.g. localhost}"
export PGPORT="${AUTHSPE_DB_PORT:-5432}"
export PGDATABASE="${AUTHSPE_DB_NAME:?Set AUTHSPE_DB_NAME, e.g. authspe}"
export PGUSER="${AUTHSPE_DB_USER:?Set AUTHSPE_DB_USER}"
export PGPASSWORD="${AUTHSPE_DB_PASSWORD:?Set AUTHSPE_DB_PASSWORD}"
export PGCLIENTENCODING=UTF8
# Hides "already exists, skipping" notices.
export PGOPTIONS="-c client_min_messages=warning"

run_psql() {
    psql --no-psqlrc --quiet --set ON_ERROR_STOP=1 "$@"
}

# Bare file names from inside the migrations folder: on Windows (Git Bash), psql.exe cannot open
# the POSIX-style absolute paths (/c/...) the shell produces.
cd "$MIGRATIONS_DIR"

echo "Ensuring schema_version exists ..."
run_psql --file "V001__schema_version.sql"

# tr: psql.exe ends its lines with CRLF on Windows.
applied="$(run_psql --tuples-only --no-align --command "SELECT script_name FROM schema_version;" | tr -d '\r')"

for script_name in V*.sql; do

    if [ "$script_name" = "V001__schema_version.sql" ]; then
        continue
    fi

    if grep -Fxq "$script_name" <<< "$applied"; then
        echo "Skipping $script_name (already applied)"
        continue
    fi

    echo "Applying $script_name ..."
    run_psql --single-transaction --file "$script_name" \
        --command "INSERT INTO schema_version (script_name) VALUES ('$script_name');"
done

echo "Database deployment complete."
