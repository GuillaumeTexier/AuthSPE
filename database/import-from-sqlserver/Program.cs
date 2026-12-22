// One-shot import of the former SQL Server database into an empty PostgreSQL one, already migrated
// with deploy-database.sh. SQL Server is only read. Everything is written in one transaction: an
// error leaves PostgreSQL empty. Ids and GUIDs are kept, so client applications see no change.
// Not imported (short-lived): sessions, authorization codes, MFA challenges, login throttle.
// Prints row counts only, never data.
using Microsoft.Data.SqlClient;
using Npgsql;
using NpgsqlTypes;

const NpgsqlDbType Int = NpgsqlDbType.Integer;
const NpgsqlDbType Long = NpgsqlDbType.Bigint;
const NpgsqlDbType Text = NpgsqlDbType.Varchar;
const NpgsqlDbType Bool = NpgsqlDbType.Boolean;
const NpgsqlDbType Uuid = NpgsqlDbType.Uuid;
const NpgsqlDbType Bytes = NpgsqlDbType.Bytea;
const NpgsqlDbType Time = NpgsqlDbType.TimestampTz;

// Parents before children. The first column of a table with HasIdentity is its identity column.
Table[] tables =
[
    new("Applications", "applications", true,
    [
        new("ApplicationId", "application_id", Int), new("ApplicationGuid", "application_guid", Uuid),
        new("Name", "name", Text), new("Url", "url", Text), new("ClientId", "client_id", Text),
        new("ClientSecretHash", "client_secret_hash", Text), new("WebhookUrl", "webhook_url", Text),
        new("IsActive", "is_active", Bool), new("AllowUserApi", "allow_user_api", Bool),
        new("CreatedAtUtc", "created_at_utc", Time), new("ModifiedAtUtc", "modified_at_utc", Time)
    ]),
    new("ApplicationRedirectUris", "application_redirect_uris", true,
    [
        new("ApplicationRedirectUriId", "application_redirect_uri_id", Int), new("ApplicationId", "application_id", Int),
        new("RedirectUri", "redirect_uri", Text), new("CreatedAtUtc", "created_at_utc", Time)
    ]),
    new("Users", "users", true,
    [
        new("UserId", "user_id", Int), new("UserGuid", "user_guid", Uuid), new("LastName", "last_name", Text),
        new("FirstName", "first_name", Text), new("LicenceNumber", "licence_number", Text), new("Email", "email", Text),
        new("PasswordHash", "password_hash", Text), new("PasswordAlgorithm", "password_algorithm", Text),
        new("IsActive", "is_active", Bool), new("IsAdmin", "is_admin", Bool),
        new("CreatedAtUtc", "created_at_utc", Time), new("ModifiedAtUtc", "modified_at_utc", Time)
    ]),
    new("UserTotp", "user_totp", false,
    [
        new("UserId", "user_id", Int), new("SecretEncrypted", "secret_encrypted", Bytes),
        new("ConfirmedAtUtc", "confirmed_at_utc", Time), new("LastUsedStep", "last_used_step", Long),
        new("CreatedAtUtc", "created_at_utc", Time)
    ]),
    new("UserWebAuthnCredentials", "user_webauthn_credentials", true,
    [
        new("WebAuthnCredentialId", "webauthn_credential_id", Int), new("CredentialGuid", "credential_guid", Uuid),
        new("UserId", "user_id", Int), new("CredentialId", "credential_id", Bytes), new("PublicKey", "public_key", Bytes),
        new("SignCount", "sign_count", Long), new("AaGuid", "aa_guid", Uuid), new("Name", "name", Text),
        new("CreatedAtUtc", "created_at_utc", Time), new("LastUsedAtUtc", "last_used_at_utc", Time)
    ]),
    new("UserRecoveryCodes", "user_recovery_codes", true,
    [
        new("UserRecoveryCodeId", "user_recovery_code_id", Int), new("UserId", "user_id", Int),
        new("CodeHash", "code_hash", Text), new("UsedAtUtc", "used_at_utc", Time)
    ]),
    new("WebhookDeliveries", "webhook_deliveries", true,
    [
        new("WebhookDeliveryId", "webhook_delivery_id", Long), new("EventGuid", "event_guid", Uuid),
        new("ApplicationId", "application_id", Int), new("EventType", "event_type", Text), new("UserGuid", "user_guid", Uuid),
        new("CreatedAtUtc", "created_at_utc", Time), new("AttemptCount", "attempt_count", Int),
        new("NextAttemptAtUtc", "next_attempt_at_utc", Time), new("LastAttemptAtUtc", "last_attempt_at_utc", Time),
        new("LastStatusCode", "last_status_code", Int), new("LastError", "last_error", Text),
        new("DeliveredAtUtc", "delivered_at_utc", Time), new("AbandonedAtUtc", "abandoned_at_utc", Time)
    ])
];

await using var source = new SqlConnection(Required("AUTHSPE_SOURCE_CONNECTION"));
await using var target = new NpgsqlConnection(Required("AUTHSPE_TARGET_CONNECTION"));
await source.OpenAsync();
await target.OpenAsync();
await using var transaction = await target.BeginTransactionAsync();

foreach (var table in tables)
{
    if (await CountTargetAsync(table) > 0)
    {
        Console.Error.WriteLine($"Table {table.Target} is not empty: nothing was imported.");
        return 1;
    }
}

foreach (var table in tables)
{
    await CopyAsync(table);

    if (table.HasIdentity)
    {
        // The next generated id follows the highest imported one.
        var id = table.Columns[0].Target;
        await using var command = new NpgsqlCommand(
            $"SELECT setval(pg_get_serial_sequence('{table.Target}', '{id}'), COALESCE(max({id}), 0) + 1, false) FROM {table.Target}", target);
        await command.ExecuteNonQueryAsync();
    }

    await using var count = new SqlCommand($"SELECT COUNT_BIG(*) FROM dbo.{table.Source}", source);
    var expected = (long)(await count.ExecuteScalarAsync())!;
    var actual = await CountTargetAsync(table);
    Console.WriteLine($"{table.Target,-28} SQL Server: {expected,6}   PostgreSQL: {actual,6}");
    if (expected != actual)
    {
        Console.Error.WriteLine("Row counts differ (is the API still running on SQL Server?): nothing was imported.");
        return 1;
    }
}

await transaction.CommitAsync();
Console.WriteLine("Import complete.");
return 0;

async Task CopyAsync(Table table)
{
    var columns = table.Columns;
    await using var select = new SqlCommand(
        $"SELECT {string.Join(", ", columns.Select(c => $"[{c.Source}]"))} FROM dbo.{table.Source} ORDER BY 1", source);
    await using var reader = await select.ExecuteReaderAsync();
    await using var writer = await target.BeginBinaryImportAsync(
        $"COPY {table.Target} ({string.Join(", ", columns.Select(c => c.Target))}) FROM STDIN (FORMAT BINARY)");

    while (await reader.ReadAsync())
    {
        await writer.StartRowAsync();
        for (var i = 0; i < columns.Length; i++)
        {
            if (reader.IsDBNull(i))
            {
                await writer.WriteNullAsync();
                continue;
            }

            // DATETIME2 columns hold UTC times without saying so.
            var value = reader.GetValue(i);
            await writer.WriteAsync(value is DateTime time ? DateTime.SpecifyKind(time, DateTimeKind.Utc) : value, columns[i].Type);
        }
    }

    await writer.CompleteAsync();
}

async Task<long> CountTargetAsync(Table table)
{
    await using var command = new NpgsqlCommand($"SELECT count(*) FROM {table.Target}", target);
    return (long)(await command.ExecuteScalarAsync())!;
}

static string Required(string name) =>
    Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
        ? value
        : throw new InvalidOperationException($"Set the {name} environment variable.");

internal sealed record Column(string Source, string Target, NpgsqlDbType Type);

internal sealed record Table(string Source, string Target, bool HasIdentity, Column[] Columns);
