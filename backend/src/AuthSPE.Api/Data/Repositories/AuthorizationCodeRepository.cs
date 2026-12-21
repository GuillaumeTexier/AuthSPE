using System.Data;
using AuthSPE.Api.Models.Entities;
using Microsoft.Data.SqlClient;

namespace AuthSPE.Api.Data.Repositories;

public sealed class AuthorizationCodeRepository(ISqlConnectionFactory connectionFactory) : IAuthorizationCodeRepository
{
    public async Task CreateAsync(
        string codeHash,
        string clientId,
        Guid userGuid,
        string redirectUri,
        string codeChallenge,
        int lifetimeSeconds,
        CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_AuthorizationCode_Create";

        command.Parameters.Add(new SqlParameter("@CodeHash", SqlDbType.Char, 64) { Value = codeHash });
        command.Parameters.Add(new SqlParameter("@ClientId", SqlDbType.NVarChar, 100) { Value = clientId });
        command.Parameters.Add(new SqlParameter("@UserGuid", SqlDbType.UniqueIdentifier) { Value = userGuid });
        command.Parameters.Add(new SqlParameter("@RedirectUri", SqlDbType.NVarChar, 500) { Value = redirectUri });
        command.Parameters.Add(new SqlParameter("@CodeChallenge", SqlDbType.VarChar, 128) { Value = codeChallenge });
        command.Parameters.Add(new SqlParameter("@LifetimeSeconds", SqlDbType.Int) { Value = lifetimeSeconds });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<AuthorizationCodeEntity?> ConsumeAsync(string codeHash, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_AuthorizationCode_Consume";
        command.Parameters.Add(new SqlParameter("@CodeHash", SqlDbType.Char, 64) { Value = codeHash });

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new AuthorizationCodeEntity
        {
            ClientId = reader.GetString(reader.GetOrdinal("ClientId")),
            UserGuid = reader.GetGuid(reader.GetOrdinal("UserGuid")),
            RedirectUri = reader.GetString(reader.GetOrdinal("RedirectUri")),
            CodeChallenge = reader.GetString(reader.GetOrdinal("CodeChallenge"))
        };
    }
}
