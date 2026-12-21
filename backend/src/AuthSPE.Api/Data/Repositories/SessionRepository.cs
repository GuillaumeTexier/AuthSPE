using System.Data;
using Microsoft.Data.SqlClient;

namespace AuthSPE.Api.Data.Repositories;

public sealed class SessionRepository(ISqlConnectionFactory connectionFactory) : ISessionRepository
{
    public async Task CreateAsync(
        string tokenHash,
        Guid userGuid,
        bool isPersistent,
        int idleMinutes,
        int maxLifetimeMinutes,
        string? userAgent,
        string? ipAddress,
        CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Session_Create";

        command.Parameters.Add(new SqlParameter("@TokenHash", SqlDbType.Char, 64) { Value = tokenHash });
        command.Parameters.Add(new SqlParameter("@UserGuid", SqlDbType.UniqueIdentifier) { Value = userGuid });
        command.Parameters.Add(new SqlParameter("@IsPersistent", SqlDbType.Bit) { Value = isPersistent });
        command.Parameters.Add(new SqlParameter("@IdleMinutes", SqlDbType.Int) { Value = idleMinutes });
        command.Parameters.Add(new SqlParameter("@MaxLifetimeMinutes", SqlDbType.Int) { Value = maxLifetimeMinutes });
        command.Parameters.Add(new SqlParameter("@UserAgent", SqlDbType.NVarChar, 300) { Value = Truncate(userAgent, 300) ?? (object)DBNull.Value });
        command.Parameters.Add(new SqlParameter("@IpAddress", SqlDbType.VarChar, 45) { Value = Truncate(ipAddress, 45) ?? (object)DBNull.Value });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<SessionUser?> ValidateAsync(string tokenHash, int idleMinutes, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Session_Validate";
        command.Parameters.Add(new SqlParameter("@TokenHash", SqlDbType.Char, 64) { Value = tokenHash });
        command.Parameters.Add(new SqlParameter("@IdleMinutes", SqlDbType.Int) { Value = idleMinutes });

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new SessionUser(
            reader.GetGuid(reader.GetOrdinal("UserGuid")),
            reader.GetBoolean(reader.GetOrdinal("IsAdmin")));
    }

    public async Task RevokeAsync(string tokenHash, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Session_Revoke";
        command.Parameters.Add(new SqlParameter("@TokenHash", SqlDbType.Char, 64) { Value = tokenHash });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static string? Truncate(string? value, int maxLength) =>
        string.IsNullOrEmpty(value) ? null : value.Length <= maxLength ? value : value[..maxLength];
}
