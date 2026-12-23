using AuthSPE.Api.Models.Entities;
using Npgsql;

namespace AuthSPE.Api.Data.Repositories;

public sealed class MfaRepository(IDbConnectionFactory connectionFactory) : IMfaRepository
{
    public Task<MfaStatusEntity?> GetStatusAsync(Guid userGuid, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_user_mfa_get_status",
            reader => new MfaStatusEntity(
                reader.Get<bool>("totp_enabled"),
                reader.Get<int>("webauthn_credential_count"),
                reader.Get<int>("recovery_codes_remaining")),
            cancellationToken,
            UserGuid(userGuid));

    public Task ResetAsync(Guid userGuid, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_user_mfa_reset", cancellationToken, UserGuid(userGuid));

    public Task SetPendingTotpAsync(Guid userGuid, byte[] secretEncrypted, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_user_totp_set_pending", cancellationToken,
            UserGuid(userGuid),
            DbParam.Bytes("p_secret_encrypted", secretEncrypted));

    public Task<TotpSecretEntity?> GetTotpForAuthAsync(Guid userGuid, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_user_totp_get_for_auth",
            reader => new TotpSecretEntity(
                reader.Get<byte[]>("secret_encrypted"),
                reader.Get<bool>("is_confirmed"),
                reader.Get<long>("last_used_step")),
            cancellationToken,
            UserGuid(userGuid));

    public Task<bool> ConfirmTotpAsync(Guid userGuid, long step, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<bool>("sp_user_totp_confirm", cancellationToken,
            UserGuid(userGuid), DbParam.BigInt("p_step", step));

    public Task<bool> UseTotpStepAsync(Guid userGuid, long step, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<bool>("sp_user_totp_use_step", cancellationToken,
            UserGuid(userGuid), DbParam.BigInt("p_step", step));

    public Task DeleteTotpAsync(Guid userGuid, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_user_totp_delete", cancellationToken, UserGuid(userGuid));

    public Task<Guid> CreateWebAuthnCredentialAsync(
        Guid userGuid,
        byte[] credentialId,
        byte[] publicKey,
        long signCount,
        Guid? aaGuid,
        string name,
        CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<Guid>("sp_webauthn_credential_create", cancellationToken,
            UserGuid(userGuid),
            CredentialId(credentialId),
            DbParam.Bytes("p_public_key", publicKey),
            DbParam.BigInt("p_sign_count", signCount),
            DbParam.Uuid("p_aa_guid", aaGuid == Guid.Empty ? null : aaGuid),
            DbParam.Text("p_name", name, 100));

    public Task<IReadOnlyList<WebAuthnCredentialEntity>> ListWebAuthnCredentialsAsync(Guid userGuid, CancellationToken cancellationToken) =>
        connectionFactory.QueryFunctionAsync("sp_webauthn_credential_list_by_user",
            reader => new WebAuthnCredentialEntity(
                reader.Get<Guid>("credential_guid"),
                reader.Get<byte[]>("credential_id"),
                reader.Get<string>("name"),
                reader.Get<DateTime>("created_at_utc"),
                reader.Get<DateTime?>("last_used_at_utc")),
            cancellationToken,
            UserGuid(userGuid));

    public Task<WebAuthnCredentialKeyEntity?> GetWebAuthnCredentialAsync(byte[] credentialId, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_webauthn_credential_get_by_credential_id",
            reader => new WebAuthnCredentialKeyEntity(
                reader.Get<Guid>("user_guid"),
                reader.Get<Guid>("credential_guid"),
                reader.Get<byte[]>("public_key"),
                reader.Get<long>("sign_count")),
            cancellationToken,
            CredentialId(credentialId));

    public Task RecordWebAuthnUseAsync(byte[] credentialId, long signCount, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_webauthn_credential_record_use", cancellationToken,
            CredentialId(credentialId),
            DbParam.BigInt("p_sign_count", signCount));

    public Task<bool> DeleteWebAuthnCredentialAsync(Guid userGuid, Guid credentialGuid, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<bool>("sp_webauthn_credential_delete", cancellationToken,
            UserGuid(userGuid),
            DbParam.Uuid("p_credential_guid", credentialGuid));

    public Task ReplaceRecoveryCodesAsync(Guid userGuid, IEnumerable<string> codeHashes, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_recovery_codes_replace", cancellationToken,
            UserGuid(userGuid),
            DbParam.TextArray("p_code_hashes", codeHashes, 64));

    public Task<bool> UseRecoveryCodeAsync(Guid userGuid, string codeHash, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<bool>("sp_recovery_code_use", cancellationToken,
            UserGuid(userGuid),
            DbParam.Text("p_code_hash", codeHash, 64));

    public Task CreateLoginChallengeAsync(string tokenHash, Guid userGuid, bool isPersistent, int lifetimeSeconds, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_mfa_challenge_create_login", cancellationToken,
            TokenHash(tokenHash),
            UserGuid(userGuid),
            DbParam.Boolean("p_is_persistent", isPersistent),
            DbParam.Integer("p_lifetime_seconds", lifetimeSeconds));

    public Task<MfaLoginChallengeEntity?> GetLoginChallengeAsync(string tokenHash, int maxAttempts, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_mfa_challenge_get_login",
            reader => new MfaLoginChallengeEntity(
                reader.Get<Guid>("user_guid"),
                reader.Get<string>("login"),
                reader.Get<bool>("is_persistent"),
                reader.Get<string?>("options_json")),
            cancellationToken,
            TokenHash(tokenHash),
            DbParam.Integer("p_max_attempts", maxAttempts));

    public Task SetLoginChallengeOptionsAsync(string tokenHash, string optionsJson, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_mfa_challenge_set_options", cancellationToken,
            TokenHash(tokenHash),
            DbParam.Text("p_options_json", optionsJson));

    public Task RegisterLoginChallengeFailureAsync(string tokenHash, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_mfa_challenge_register_failure", cancellationToken, TokenHash(tokenHash));

    public Task<bool> ConsumeLoginChallengeAsync(string tokenHash, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<bool>("sp_mfa_challenge_consume", cancellationToken, TokenHash(tokenHash));

    public Task SetRegistrationChallengeAsync(Guid userGuid, string optionsJson, int lifetimeSeconds, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_mfa_challenge_set_registration", cancellationToken,
            UserGuid(userGuid),
            DbParam.Text("p_options_json", optionsJson),
            DbParam.Integer("p_lifetime_seconds", lifetimeSeconds));

    public Task<string?> TakeRegistrationChallengeAsync(Guid userGuid, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<string>("sp_mfa_challenge_take_registration", cancellationToken, UserGuid(userGuid));

    private static NpgsqlParameter UserGuid(Guid userGuid) => DbParam.Uuid("p_user_guid", userGuid);

    private static NpgsqlParameter CredentialId(byte[] credentialId) => DbParam.Bytes("p_credential_id", credentialId);

    private static NpgsqlParameter TokenHash(string hash) => DbParam.Text("p_token_hash", hash, 64);
}
