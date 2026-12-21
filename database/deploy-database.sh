#!/usr/bin/env bash
# Applies pending migrations from ./migrations against SQL Server, in order, tracking what
# has already run in dbo.SchemaVersion. Safe to re-run: already-applied scripts are skipped.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MIGRATIONS_DIR="$SCRIPT_DIR/migrations"

: "${AUTHSPE_DB_SERVER:?Set AUTHSPE_DB_SERVER, e.g. localhost,1434}"
: "${AUTHSPE_DB_NAME:?Set AUTHSPE_DB_NAME, e.g. AuthSPE}"
: "${AUTHSPE_DB_USER:?Set AUTHSPE_DB_USER}"
: "${AUTHSPE_DB_PASSWORD:?Set AUTHSPE_DB_PASSWORD}"

run_sqlcmd() {
    sqlcmd -S "$AUTHSPE_DB_SERVER" -d "$AUTHSPE_DB_NAME" -U "$AUTHSPE_DB_USER" -P "$AUTHSPE_DB_PASSWORD" -b "$@"
}

echo "Ensuring dbo.SchemaVersion exists ..."
run_sqlcmd -i "$MIGRATIONS_DIR/V001__create_schemaversion_table.sql"

applied="$(run_sqlcmd -h -1 -W -Q "SET NOCOUNT ON; SELECT ScriptName FROM dbo.SchemaVersion;")"

for script_path in "$MIGRATIONS_DIR"/V*.sql; do
    script_name="$(basename "$script_path")"

    if [ "$script_name" = "V001__create_schemaversion_table.sql" ]; then
        continue
    fi

    if grep -Fxq "$script_name" <<< "$applied"; then
        echo "Skipping $script_name (already applied)"
        continue
    fi

    echo "Applying $script_name ..."
    run_sqlcmd -i "$script_path"
    run_sqlcmd -Q "SET NOCOUNT ON; INSERT INTO dbo.SchemaVersion (ScriptName) VALUES ('$script_name');"
done

echo "Database deployment complete."
