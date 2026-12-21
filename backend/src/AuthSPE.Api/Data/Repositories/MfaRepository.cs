using System.Data;
using AuthSPE.Api.Models.Entities;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.Server;

namespace AuthSPE.Api.Data.Repositories;

public sealed class MfaRepository(ISqlConnectionFactory connectionFactory) : IMfaRepository
{
    public async Task<MfaStatusEntity?> GetStatusAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, "dbo.sp_UserMfa_GetStatus", UserGuid(userGuid));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new MfaStatusEntity(
            reader.GetBoolean(reader.GetOrdinal("TotpEnabled")),
            reader.GetInt32(reader.GetOrdinal("WebAuthnCredentialCount")),
            reader.GetInt32(reader.GetOrdinal("RecoveryCodesRemaining")));
    }

    public Task ResetAsync(Guid userGuid, CancellationToken cancellationToken) =>
        ExecuteAsync("dbo.sp_UserMfa_Reset", cancellationToken, UserGuid(userGuid));

    public Task SetPendingTotpAsync(Guid userGuid, byte[] secretEncrypted, CancellationToken cancellationToken) =>
        ExecuteAsync("dbo.sp_UserTotp_SetPending", cancellationToken,
            UserGuid(userGuid),
            new SqlParameter("@SecretEncrypted", SqlDbType.VarBinary, 200) { Value = secretEncrypted });

    public async Task<TotpSecretEntity?> GetTotpForAuthAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, "dbo.sp_UserTotp_GetForAuth", UserGuid(userGuid));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new TotpSecretEntity(
            (byte[])reader["SecretEncrypted"],
            reader.GetBoolean(reader.GetOrdinal("IsConfirmed")),
            reader.GetInt64(reader.GetOrdinal("LastUsedStep")));
    }

    public Task<bool> ConfirmTotpAsync(Guid userGuid, long step, CancellationToken cancellationToken) =>
        ExecuteFlagAsync("dbo.sp_UserTotp_Confirm", cancellationToken, UserGuid(userGuid), Step(step));

    public Task<bool> UseTotpStepAsync(Guid userGuid, long step, CancellationToken cancellationToken) =>
        ExecuteFlagAsync("dbo.sp_UserTotp_UseStep", cancellationToken, UserGuid(userGuid), Step(step));

    public Task DeleteTotpAsync(Guid userGuid, CancellationToken cancellationToken) =>
        ExecuteAsync("dbo.sp_UserTotp_Delete", cancellationToken, UserGuid(userGuid));

    public async Task<Guid> CreateWebAuthnCredentialAsync(
        Guid userGuid,
        byte[] credentialId,
        byte[] publicKey,
        long signCount,
        Guid? aaGuid,
        string name,
        CancellationToken cancellationToken)
    {
        var output = new SqlParameter("@CredentialGuid", SqlDbType.UniqueIdentifier) { Direction = ParameterDirection.Output };

        await ExecuteAsync("dbo.sp_WebAuthnCredential_Create", cancellationToken,
            UserGuid(userGuid),
            CredentialId(credentialId),
            new SqlParameter("@PublicKey", SqlDbType.VarBinary, -1) { Value = publicKey },
            new SqlParameter("@SignCount", SqlDbType.BigInt) { Value = signCount },
            new SqlParameter("@AaGuid", SqlDbType.UniqueIdentifier) { Value = aaGuid is { } g && g != Guid.Empty ? g : DBNull.Value },
            new SqlParameter("@Name", SqlDbType.NVarChar, 100) { Value = name },
            output);

        return (Guid)output.Value;
    }

    public async Task<IReadOnlyList<WebAuthnCredentialEntity>> ListWebAuthnCredentialsAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, "dbo.sp_WebAuthnCredential_ListByUser", UserGuid(userGuid));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        var credentials = new List<WebAuthnCredentialEntity>();
        while (await reader.ReadAsync(cancellationToken))
        {
            var lastUsedOrdinal = reader.GetOrdinal("LastUsedAtUtc");
            credentials.Add(new WebAuthnCredentialEntity(
                reader.GetGuid(reader.GetOrdinal("CredentialGuid")),
                (byte[])reader["CredentialId"],
                reader.GetString(reader.GetOrdinal("Name")),
                reader.GetDateTime(reader.GetOrdinal("CreatedAtUtc")),
                reader.IsDBNull(lastUsedOrdinal) ? null : reader.GetDateTime(lastUsedOrdinal)));
        }

        return credentials;
    }

    public async Task<WebAuthnCredentialKeyEntity?> GetWebAuthnCredentialAsync(byte[] credentialId, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, "dbo.sp_WebAuthnCredential_GetByCredentialId", CredentialId(credentialId));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new WebAuthnCredentialKeyEntity(
            reader.GetGuid(reader.GetOrdinal("UserGuid")),
            reader.GetGuid(reader.GetOrdinal("CredentialGuid")),
            (byte[])reader["PublicKey"],
            reader.GetInt64(reader.GetOrdinal("SignCount")));
    }

    public Task RecordWebAuthnUseAsync(byte[] credentialId, long signCount, CancellationToken cancellationToken) =>
        ExecuteAsync("dbo.sp_WebAuthnCredential_RecordUse", cancellationToken,
            CredentialId(credentialId),
            new SqlParameter("@SignCount", SqlDbType.BigInt) { Value = signCount });

    public Task<bool> DeleteWebAuthnCredentialAsync(Guid userGuid, Guid credentialGuid, CancellationToken cancellationToken) =>
        ExecuteFlagAsync("dbo.sp_WebAuthnCredential_Delete", cancellationToken,
            UserGuid(userGuid),
            new SqlParameter("@CredentialGuid", SqlDbType.UniqueIdentifier) { Value = credentialGuid });

    public Task ReplaceRecoveryCodesAsync(Guid userGuid, IEnumerable<string> codeHashes, CancellationToken cancellationToken)
    {
        var metadata = new SqlMetaData("Hash", SqlDbType.Char, 64);
        var rows = codeHashes.Select(hash =>
        {
            var record = new SqlDataRecord(metadata);
            record.SetString(0, hash);
            return record;
        }).ToList();

        // A table-valued parameter cannot be an empty list of records: null stands for "no rows".
        return ExecuteAsync("dbo.sp_RecoveryCodes_Replace", cancellationToken,
            UserGuid(userGuid),
            new SqlParameter("@CodeHashes", SqlDbType.Structured)
            {
                TypeName = "dbo.udt_HashList",
                Value = rows.Count > 0 ? rows : null
            });
    }

    public Task<bool> UseRecoveryCodeAsync(Guid userGuid, string codeHash, CancellationToken cancellationToken) =>
        ExecuteFlagAsync("dbo.sp_RecoveryCode_Use", cancellationToken, UserGuid(userGuid), TokenHash(codeHash, "@CodeHash"));

    public Task CreateLoginChallengeAsync(string tokenHash, Guid userGuid, bool isPersistent, int lifetimeSeconds, CancellationToken cancellationToken) =>
        ExecuteAsync("dbo.sp_MfaChallenge_CreateLogin", cancellationToken,
            TokenHash(tokenHash),
            UserGuid(userGuid),
            new SqlParameter("@IsPersistent", SqlDbType.Bit) { Value = isPersistent },
            new SqlParameter("@LifetimeSeconds", SqlDbType.Int) { Value = lifetimeSeconds });

    public async Task<MfaLoginChallengeEntity?> GetLoginChallengeAsync(string tokenHash, int maxAttempts, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, "dbo.sp_MfaChallenge_GetLogin",
            TokenHash(tokenHash),
            new SqlParameter("@MaxAttempts", SqlDbType.Int) { Value = maxAttempts });
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        var optionsOrdinal = reader.GetOrdinal("OptionsJson");
        return new MfaLoginChallengeEntity(
            reader.GetGuid(reader.GetOrdinal("UserGuid")),
            reader.GetString(reader.GetOrdinal("Email")),
            reader.GetBoolean(reader.GetOrdinal("IsPersistent")),
            reader.IsDBNull(optionsOrdinal) ? null : reader.GetString(optionsOrdinal));
    }

    public Task SetLoginChallengeOptionsAsync(string tokenHash, string optionsJson, CancellationToken cancellationToken) =>
        ExecuteAsync("dbo.sp_MfaChallenge_SetOptions", cancellationToken, TokenHash(tokenHash), OptionsJson(optionsJson));

    public Task RegisterLoginChallengeFailureAsync(string tokenHash, CancellationToken cancellationToken) =>
        ExecuteAsync("dbo.sp_MfaChallenge_RegisterFailure", cancellationToken, TokenHash(tokenHash));

    public Task<bool> ConsumeLoginChallengeAsync(string tokenHash, CancellationToken cancellationToken) =>
        ExecuteFlagAsync("dbo.sp_MfaChallenge_Consume", cancellationToken, TokenHash(tokenHash));

    public Task SetRegistrationChallengeAsync(Guid userGuid, string optionsJson, int lifetimeSeconds, CancellationToken cancellationToken) =>
        ExecuteAsync("dbo.sp_MfaChallenge_SetRegistration", cancellationToken,
            UserGuid(userGuid),
            OptionsJson(optionsJson),
            new SqlParameter("@LifetimeSeconds", SqlDbType.Int) { Value = lifetimeSeconds });

    public async Task<string?> TakeRegistrationChallengeAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, "dbo.sp_MfaChallenge_TakeRegistration", UserGuid(userGuid));
        var result = await command.ExecuteScalarAsync(cancellationToken);
        return result as string;
    }

    private async Task ExecuteAsync(string procedure, CancellationToken cancellationToken, params SqlParameter[] parameters)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, procedure, parameters);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    /// <summary>For procedures ending with "SELECT @@ROWCOUNT AS …": true when a row was affected.</summary>
    private async Task<bool> ExecuteFlagAsync(string procedure, CancellationToken cancellationToken, params SqlParameter[] parameters)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, procedure, parameters);
        var result = await command.ExecuteScalarAsync(cancellationToken);
        return result is int affected && affected > 0;
    }

    private static SqlCommand CreateCommand(SqlConnection connection, string procedure, params SqlParameter[] parameters)
    {
        var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = procedure;
        command.Parameters.AddRange(parameters);
        return command;
    }

    private static SqlParameter UserGuid(Guid userGuid) =>
        new("@UserGuid", SqlDbType.UniqueIdentifier) { Value = userGuid };

    private static SqlParameter Step(long step) =>
        new("@Step", SqlDbType.BigInt) { Value = step };

    private static SqlParameter CredentialId(byte[] credentialId) =>
        new("@CredentialId", SqlDbType.VarBinary, 1023) { Value = credentialId };

    private static SqlParameter TokenHash(string hash, string name = "@TokenHash") =>
        new(name, SqlDbType.Char, 64) { Value = hash };

    private static SqlParameter OptionsJson(string json) =>
        new("@OptionsJson", SqlDbType.NVarChar, -1) { Value = json };
}
