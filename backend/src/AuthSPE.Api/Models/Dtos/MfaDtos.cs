using Fido2NetLib;

namespace AuthSPE.Api.Models.Dtos;

// --- Login, second step ---

/// <summary>TOTP code or recovery code typed after the password. ReturnUrl as in <see cref="LoginRequest"/>.</summary>
public sealed record MfaCodeRequest(string Code, string? ReturnUrl = null);

public sealed record MfaWebAuthnLoginRequest(AuthenticatorAssertionRawResponse Assertion, string? ReturnUrl = null);

// --- Account page ---

public sealed record WebAuthnCredentialDto(Guid CredentialGuid, string Name, DateTime CreatedAtUtc, DateTime? LastUsedAtUtc);

public sealed record AccountMfaResponse(
    bool MfaEnabled,
    bool TotpEnabled,
    int RecoveryCodesRemaining,
    IReadOnlyList<WebAuthnCredentialDto> WebAuthnCredentials);

/// <summary>Secret (Base32, for manual entry), otpauth URI and its QR code as a PNG data URI.</summary>
public sealed record TotpSetupResponse(string Secret, string OtpAuthUri, string QrCodeDataUri);

public sealed record TotpConfirmRequest(string Code);

public sealed record WebAuthnRegisterRequest(string Name, AuthenticatorAttestationRawResponse Attestation);

/// <summary>Current password, required for changes that weaken or replace the second factor.</summary>
public sealed record PasswordConfirmationRequest(string Password);

/// <summary>
/// RecoveryCodes is set only when new codes were just generated (first method enabled, or
/// regeneration): it is the one and only time they are shown.
/// </summary>
public sealed record MfaChangeResponse(IReadOnlyList<string>? RecoveryCodes);
