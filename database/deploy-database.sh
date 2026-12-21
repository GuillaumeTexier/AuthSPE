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

# Optional:
#   AUTHSPE_SQLCMD          sqlcmd executable (default: sqlcmd from PATH), e.g. /opt/mssql-tools18/bin/sqlcmd
#   AUTHSPE_SQLCMD_OPTIONS  extra options, e.g. "-C" to trust a self-signed server certificate
#                           (needed by sqlcmd 18, which encrypts by default)
#   AUTHSPE_DB_CREATE=1     create the database first when it does not exist
SQLCMD="${AUTHSPE_SQLCMD:-sqlcmd}"
read -r -a SQLCMD_OPTIONS <<< "${AUTHSPE_SQLCMD_OPTIONS:-}"

# -I: QUOTED_IDENTIFIER ON (sqlcmd defaults to OFF). Required by the filtered unique index on
# Users.LicenceNumber, and captured at creation time by every procedure writing to that table.
run_sqlcmd_on() {
    local database="$1"
    shift
    "$SQLCMD" -S "$AUTHSPE_DB_SERVER" -d "$database" -U "$AUTHSPE_DB_USER" -P "$AUTHSPE_DB_PASSWORD" \
        -b -I ${SQLCMD_OPTIONS[@]+"${SQLCMD_OPTIONS[@]}"} "$@"
}

run_sqlcmd() {
    run_sqlcmd_on "$AUTHSPE_DB_NAME" "$@"
}

if [ "${AUTHSPE_DB_CREATE:-0}" = "1" ]; then
    echo "Ensuring database $AUTHSPE_DB_NAME exists ..."
    run_sqlcmd_on master -Q "IF DB_ID(N'$AUTHSPE_DB_NAME') IS NULL CREATE DATABASE [$AUTHSPE_DB_NAME];"
fi

# Scripts are passed to sqlcmd by bare file name from inside the migrations folder: on Windows
# (Git Bash), sqlcmd.exe cannot open the POSIX-style absolute paths (/c/...) the shell produces.
cd "$MIGRATIONS_DIR"

echo "Ensuring dbo.SchemaVersion exists ..."
run_sqlcmd -i "V001__create_schemaversion_table.sql"

applied="$(run_sqlcmd -h -1 -W -Q "SET NOCOUNT ON; SELECT ScriptName FROM dbo.SchemaVersion;")"

for script_name in V*.sql; do

    if [ "$script_name" = "V001__create_schemaversion_table.sql" ]; then
        continue
    fi

    if grep -Fxq "$script_name" <<< "$applied"; then
        echo "Skipping $script_name (already applied)"
        continue
    fi

    echo "Applying $script_name ..."
    run_sqlcmd -i "$script_name"
    run_sqlcmd -Q "SET NOCOUNT ON; INSERT INTO dbo.SchemaVersion (ScriptName) VALUES ('$script_name');"
done

echo "Database deployment complete."
