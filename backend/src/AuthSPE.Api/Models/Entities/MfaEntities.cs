namespace AuthSPE.Api.Models.Entities;

/// <summary>Second factors a user can use, from sp_user_mfa_get_status.</summary>
public sealed record MfaStatusEntity(bool TotpEnabled, int WebAuthnCredentialCount, int RecoveryCodesRemaining)
{
    public bool IsEnabled => TotpEnabled || WebAuthnCredentialCount > 0;
}

/// <summary>Internal-only: the encrypted TOTP secret. Never serialized.</summary>
public sealed record TotpSecretEntity(byte[] SecretEncrypted, bool IsConfirmed, long LastUsedStep);

/// <summary>A WebAuthn credential as listed to its owner (no public key).</summary>
public sealed record WebAuthnCredentialEntity(
    Guid CredentialGuid,
    byte[] CredentialId,
    string Name,
    DateTime CreatedAtUtc,
    DateTime? LastUsedAtUtc);

/// <summary>Internal-only: what an assertion is checked against.</summary>
public sealed record WebAuthnCredentialKeyEntity(Guid UserGuid, Guid CredentialGuid, byte[] PublicKey, long SignCount);

/// <summary>A pending login: password checked, second factor awaited.</summary>
public sealed record MfaLoginChallengeEntity(Guid UserGuid, string Email, bool IsPersistent, string? OptionsJson);
