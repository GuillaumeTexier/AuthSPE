using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Data.Repositories;

/// <summary>One method per MFA stored procedure (migration V013).</summary>
public interface IMfaRepository
{
    /// <summary>Null for an unknown user.</summary>
    Task<MfaStatusEntity?> GetStatusAsync(Guid userGuid, CancellationToken cancellationToken);

    Task ResetAsync(Guid userGuid, CancellationToken cancellationToken);

    /// <summary>Throws SqlException 50011 when a confirmed TOTP already exists.</summary>
    Task SetPendingTotpAsync(Guid userGuid, byte[] secretEncrypted, CancellationToken cancellationToken);

    Task<TotpSecretEntity?> GetTotpForAuthAsync(Guid userGuid, CancellationToken cancellationToken);

    Task<bool> ConfirmTotpAsync(Guid userGuid, long step, CancellationToken cancellationToken);

    /// <summary>False when <paramref name="step"/> is not newer than the last accepted one (replay).</summary>
    Task<bool> UseTotpStepAsync(Guid userGuid, long step, CancellationToken cancellationToken);

    Task DeleteTotpAsync(Guid userGuid, CancellationToken cancellationToken);

    Task<Guid> CreateWebAuthnCredentialAsync(
        Guid userGuid,
        byte[] credentialId,
        byte[] publicKey,
        long signCount,
        Guid? aaGuid,
        string name,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<WebAuthnCredentialEntity>> ListWebAuthnCredentialsAsync(Guid userGuid, CancellationToken cancellationToken);

    Task<WebAuthnCredentialKeyEntity?> GetWebAuthnCredentialAsync(byte[] credentialId, CancellationToken cancellationToken);

    Task RecordWebAuthnUseAsync(byte[] credentialId, long signCount, CancellationToken cancellationToken);

    Task<bool> DeleteWebAuthnCredentialAsync(Guid userGuid, Guid credentialGuid, CancellationToken cancellationToken);

    /// <summary>Replaces every recovery code of the user; an empty list removes them.</summary>
    Task ReplaceRecoveryCodesAsync(Guid userGuid, IEnumerable<string> codeHashes, CancellationToken cancellationToken);

    Task<bool> UseRecoveryCodeAsync(Guid userGuid, string codeHash, CancellationToken cancellationToken);

    Task CreateLoginChallengeAsync(string tokenHash, Guid userGuid, bool isPersistent, int lifetimeSeconds, CancellationToken cancellationToken);

    Task<MfaLoginChallengeEntity?> GetLoginChallengeAsync(string tokenHash, int maxAttempts, CancellationToken cancellationToken);

    Task SetLoginChallengeOptionsAsync(string tokenHash, string optionsJson, CancellationToken cancellationToken);

    Task RegisterLoginChallengeFailureAsync(string tokenHash, CancellationToken cancellationToken);

    /// <summary>False when the challenge was already consumed (concurrent request) or expired.</summary>
    Task<bool> ConsumeLoginChallengeAsync(string tokenHash, CancellationToken cancellationToken);

    Task SetRegistrationChallengeAsync(Guid userGuid, string optionsJson, int lifetimeSeconds, CancellationToken cancellationToken);

    /// <summary>Reads and removes the pending registration; null when none or expired.</summary>
    Task<string?> TakeRegistrationChallengeAsync(Guid userGuid, CancellationToken cancellationToken);
}
