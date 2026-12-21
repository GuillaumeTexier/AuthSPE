using System.ComponentModel;
using Fido2NetLib;

namespace AuthSPE.Api.Models.Dtos;

// --- Login, second step ---

/// <summary>TOTP code or recovery code typed after the password. ReturnUrl as in <see cref="LoginRequest"/>.</summary>
public sealed record MfaCodeRequest(
    [property: Description("Code à 6 chiffres de l'application, ou code de secours.")] string Code,
    [property: Description("Comme pour POST /api/auth/login.")] string? ReturnUrl = null);

public sealed record MfaWebAuthnLoginRequest(
    [property: Description("Réponse de navigator.credentials.get(), champs binaires en base64url.")] AuthenticatorAssertionRawResponse Assertion,
    [property: Description("Comme pour POST /api/auth/login.")] string? ReturnUrl = null);

// --- Account page ---

public sealed record WebAuthnCredentialDto(Guid CredentialGuid, string Name, DateTime CreatedAtUtc, DateTime? LastUsedAtUtc);

public sealed record AccountMfaResponse(
    bool MfaEnabled,
    bool TotpEnabled,
    int RecoveryCodesRemaining,
    IReadOnlyList<WebAuthnCredentialDto> WebAuthnCredentials);

/// <summary>Secret (Base32, for manual entry), otpauth URI and its QR code as a PNG data URI.</summary>
public sealed record TotpSetupResponse(
    [property: Description("Secret en Base32, pour une saisie manuelle.")] string Secret,
    [property: Description("URI otpauth:// à donner à l'application d'authentification.")] string OtpAuthUri,
    [property: Description("QR code de l'URI, en data URI PNG.")] string QrCodeDataUri);

public sealed record TotpConfirmRequest(string Code);

public sealed record WebAuthnRegisterRequest(
    [property: Description("Nom de la clé, 100 caractères au plus.")] string Name,
    [property: Description("Réponse de navigator.credentials.create(), champs binaires en base64url.")] AuthenticatorAttestationRawResponse Attestation);

/// <summary>Current password, required for changes that weaken or replace the second factor.</summary>
public sealed record PasswordConfirmationRequest(string Password);

/// <summary>
/// RecoveryCodes is set only when new codes were just generated (first method enabled, or
/// regeneration): it is the one and only time they are shown.
/// </summary>
public sealed record MfaChangeResponse(
    [property: Description("Nouveaux codes de secours, affichés cette seule fois ; null quand aucun code n'a été généré.")] IReadOnlyList<string>? RecoveryCodes);
