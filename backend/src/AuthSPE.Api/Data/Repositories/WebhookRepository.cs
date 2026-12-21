using System.Data;
using AuthSPE.Api.Models.Entities;
using Microsoft.Data.SqlClient;

namespace AuthSPE.Api.Data.Repositories;

public sealed class WebhookRepository(ISqlConnectionFactory connectionFactory) : IWebhookRepository
{
    public async Task<IReadOnlyList<WebhookDispatchEntity>> ClaimDueAsync(int batchSize, int leaseSeconds, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, "dbo.sp_WebhookDelivery_ClaimDue",
            new SqlParameter("@BatchSize", SqlDbType.Int) { Value = batchSize },
            new SqlParameter("@LeaseSeconds", SqlDbType.Int) { Value = leaseSeconds });
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        var deliveries = new List<WebhookDispatchEntity>();
        while (await reader.ReadAsync(cancellationToken))
        {
            deliveries.Add(new WebhookDispatchEntity(
                reader.GetInt64(reader.GetOrdinal("WebhookDeliveryId")),
                reader.GetGuid(reader.GetOrdinal("EventGuid")),
                reader.GetString(reader.GetOrdinal("EventType")),
                GetNullableGuid(reader, "UserGuid"),
                reader.GetInt32(reader.GetOrdinal("AttemptCount")),
                reader.GetString(reader.GetOrdinal("ClientId")),
                GetNullableString(reader, "WebhookUrl"),
                reader.GetBoolean(reader.GetOrdinal("ApplicationIsActive"))));
        }

        return deliveries;
    }

    public async Task RecordAttemptAsync(
        long webhookDeliveryId,
        bool succeeded,
        int? statusCode,
        string? error,
        TimeSpan? retryAfter,
        CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, "dbo.sp_WebhookDelivery_RecordAttempt",
            new SqlParameter("@WebhookDeliveryId", SqlDbType.BigInt) { Value = webhookDeliveryId },
            new SqlParameter("@Succeeded", SqlDbType.Bit) { Value = succeeded },
            new SqlParameter("@StatusCode", SqlDbType.Int) { Value = (object?)statusCode ?? DBNull.Value },
            new SqlParameter("@Error", SqlDbType.NVarChar, 400) { Value = error is null ? DBNull.Value : error.Length <= 400 ? error : error[..400] },
            new SqlParameter("@RetryAfterSeconds", SqlDbType.Int) { Value = retryAfter is { } delay ? (int)delay.TotalSeconds : DBNull.Value });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<bool> EnqueueTestAsync(Guid applicationGuid, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, "dbo.sp_WebhookDelivery_EnqueueTest",
            new SqlParameter("@ApplicationGuid", SqlDbType.UniqueIdentifier) { Value = applicationGuid });

        return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) > 0;
    }

    public async Task<IReadOnlyList<WebhookDeliveryEntity>> ListByApplicationAsync(Guid applicationGuid, int top, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, "dbo.sp_WebhookDelivery_ListByApplication",
            new SqlParameter("@ApplicationGuid", SqlDbType.UniqueIdentifier) { Value = applicationGuid },
            new SqlParameter("@Top", SqlDbType.Int) { Value = top });
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        var deliveries = new List<WebhookDeliveryEntity>();
        while (await reader.ReadAsync(cancellationToken))
        {
            deliveries.Add(new WebhookDeliveryEntity(
                reader.GetGuid(reader.GetOrdinal("EventGuid")),
                reader.GetString(reader.GetOrdinal("EventType")),
                GetNullableGuid(reader, "UserGuid"),
                DateTime.SpecifyKind(reader.GetDateTime(reader.GetOrdinal("CreatedAtUtc")), DateTimeKind.Utc),
                reader.GetInt32(reader.GetOrdinal("AttemptCount")),
                GetNullableDateTime(reader, "NextAttemptAtUtc"),
                GetNullableDateTime(reader, "LastAttemptAtUtc"),
                reader.IsDBNull(reader.GetOrdinal("LastStatusCode")) ? null : reader.GetInt32(reader.GetOrdinal("LastStatusCode")),
                GetNullableString(reader, "LastError"),
                GetNullableDateTime(reader, "DeliveredAtUtc"),
                GetNullableDateTime(reader, "AbandonedAtUtc")));
        }

        return deliveries;
    }

    private static SqlCommand CreateCommand(SqlConnection connection, string procedure, params SqlParameter[] parameters)
    {
        var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = procedure;
        command.Parameters.AddRange(parameters);
        return command;
    }

    private static Guid? GetNullableGuid(SqlDataReader reader, string column) =>
        reader.IsDBNull(reader.GetOrdinal(column)) ? null : reader.GetGuid(reader.GetOrdinal(column));

    private static string? GetNullableString(SqlDataReader reader, string column) =>
        reader.IsDBNull(reader.GetOrdinal(column)) ? null : reader.GetString(reader.GetOrdinal(column));

    private static DateTime? GetNullableDateTime(SqlDataReader reader, string column) =>
        reader.IsDBNull(reader.GetOrdinal(column))
            ? null
            : DateTime.SpecifyKind(reader.GetDateTime(reader.GetOrdinal(column)), DateTimeKind.Utc);
}
