using System.ComponentModel;

namespace AuthSPE.Api.Models.Dtos;

public sealed record UserDto(
    [property: Description("Identifiant stable de l'utilisateur (claim `sub` des jetons).")] Guid UserGuid,
    string FirstName,
    string LastName,
    [property: Description("Numéro de licence, facultatif.")] string? LicenceNumber,
    [property: Description("Identifiant de connexion, unique.")] string Email,
    [property: Description("false : compte désactivé, la connexion est refusée.")] bool IsActive,
    [property: Description("Droits d'administrateur d'AuthSPE.")] bool IsAdmin,
    [property: Description("Au moins un second facteur actif (TOTP ou clé de sécurité).")] bool MfaEnabled,
    DateTime CreatedAtUtc,
    DateTime? ModifiedAtUtc);

public sealed record CreateUserRequest(
    string FirstName,
    string LastName,
    [property: Description("Numéro de licence, facultatif.")] string? LicenceNumber,
    [property: Description("Identifiant de connexion, unique.")] string Email,
    [property: Description("Mot de passe initial, stocké haché.")] string Password);

public sealed record CreateUserResponse(Guid UserGuid);

public sealed record UpdateUserRequest(
    string FirstName,
    string LastName,
    [property: Description("Numéro de licence, facultatif.")] string? LicenceNumber,
    [property: Description("Identifiant de connexion, unique.")] string Email,
    [property: Description("false désactive le compte : il ne peut plus se connecter.")] bool IsActive);

public sealed record UpdateUserPasswordRequest(string Password);

/// <summary>Admin-only: granting admin rights is never part of <see cref="UpdateUserRequest"/>.</summary>
public sealed record SetUserAdminRequest(bool IsAdmin);

/// <summary>
/// ReturnUrl is optional: a local path to go back to after login (e.g. /oauth/authorize?...).
/// RememberMe ("Rester connecté") opens a persistent session whose cookie survives the browser closing.
/// </summary>
public sealed record LoginRequest(
    string Email,
    string Password,
    [property: Description("Chemin local où revenir après la connexion, par exemple /oauth/authorize?….")] string? ReturnUrl = null,
    [property: Description("« Rester connecté » : session persistante, dont le cookie survit à la fermeture du navigateur.")] bool RememberMe = false);

/// <summary>
/// Signed in: the user and RedirectUrl (the validated ReturnUrl, or null when absent or unsafe).
/// Second factor awaited: only MfaRequired and MfaMethods ("totp", "webauthn", "recovery"); the
/// user fields stay null until the second step succeeds.
/// </summary>
public sealed record LoginResponse(
    Guid? UserGuid,
    string? FirstName,
    string? LastName,
    string? Email,
    bool IsAdmin,
    [property: Description("ReturnUrl validé, ou null s'il est absent ou n'est pas un chemin local.")] string? RedirectUrl,
    [property: Description("true : second facteur attendu ; les champs de l'utilisateur restent null.")] bool MfaRequired = false,
    [property: Description("Méthodes possibles : totp, webauthn, recovery.")] IReadOnlyList<string>? MfaMethods = null)
{
    public static LoginResponse MfaPending(IReadOnlyList<string> methods) =>
        new(null, null, null, null, false, null, MfaRequired: true, MfaMethods: methods);
}

public sealed record ForgotPasswordRequest(string Email);

public sealed record ResetPasswordRequest(
    [property: Description("Jeton du lien reçu par email (partie `#token=` de l'adresse).")] string Token,
    [property: Description("Nouveau mot de passe, de 12 à 128 caractères.")] string Password);

public sealed record CurrentUserResponse(
    Guid UserGuid,
    string FirstName,
    string LastName,
    string Email,
    bool IsAdmin);
