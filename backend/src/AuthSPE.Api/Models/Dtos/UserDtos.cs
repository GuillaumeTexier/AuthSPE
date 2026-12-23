using System.ComponentModel;

namespace AuthSPE.Api.Models.Dtos;

public sealed record UserDto(
    [property: Description("Identifiant stable de l'utilisateur (claim `sub` des jetons).")] Guid UserGuid,
    string FirstName,
    string LastName,
    [property: Description("Numéro de licence, facultatif.")] string? LicenceNumber,
    [property: Description("Login de connexion, unique. Il peut changer : utiliser `userGuid` pour reconnaître un utilisateur.")] string Login,
    [property: Description("Adresse de contact. Plusieurs utilisateurs, un parent et ses enfants par exemple, peuvent avoir la même.")] string Email,
    [property: Description("false : compte désactivé, la connexion est refusée.")] bool IsActive,
    [property: Description("Droits d'administrateur d'AuthSPE.")] bool IsAdmin,
    [property: Description("Au moins un second facteur actif (TOTP ou clé de sécurité).")] bool MfaEnabled,
    DateTime CreatedAtUtc,
    DateTime? ModifiedAtUtc);

public sealed record CreateUserRequest(
    string FirstName,
    string LastName,
    [property: Description("Numéro de licence, facultatif.")] string? LicenceNumber,
    [property: Description("Adresse de contact. Plusieurs utilisateurs, un parent et ses enfants par exemple, peuvent avoir la même.")] string Email,
    [property: Description("Mot de passe initial, stocké haché.")] string Password,
    [property: Description("Login de connexion : de 3 à 100 lettres sans accent, chiffres, points, tirets et tirets bas. Absent : prenom.nom, suivi d'un numéro s'il est déjà pris.")] string? Login = null);

public sealed record CreateUserResponse(
    Guid UserGuid,
    [property: Description("Login attribué.")] string Login);

public sealed record UpdateUserRequest(
    string FirstName,
    string LastName,
    [property: Description("Numéro de licence, facultatif.")] string? LicenceNumber,
    [property: Description("Adresse de contact. Plusieurs utilisateurs, un parent et ses enfants par exemple, peuvent avoir la même.")] string Email,
    [property: Description("false désactive le compte : il ne peut plus se connecter.")] bool IsActive,
    [property: Description("Nouveau login de connexion. Absent : inchangé.")] string? Login = null);

public sealed record UpdateUserPasswordRequest(string Password);

/// <summary>Admin-only: granting admin rights is never part of <see cref="UpdateUserRequest"/>.</summary>
public sealed record SetUserAdminRequest(bool IsAdmin);

/// <summary>
/// ReturnUrl is optional: a local path to go back to after login (e.g. /oauth/authorize?...).
/// RememberMe ("Rester connecté") opens a persistent session whose cookie survives the browser closing.
/// </summary>
public sealed record LoginRequest(
    string Login,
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
    string? Login,
    string? Email,
    bool IsAdmin,
    [property: Description("ReturnUrl validé, ou null s'il est absent ou n'est pas un chemin local.")] string? RedirectUrl,
    [property: Description("true : second facteur attendu ; les champs de l'utilisateur restent null.")] bool MfaRequired = false,
    [property: Description("Méthodes possibles : totp, webauthn, recovery.")] IReadOnlyList<string>? MfaMethods = null)
{
    public static LoginResponse MfaPending(IReadOnlyList<string> methods) =>
        new(null, null, null, null, null, false, null, MfaRequired: true, MfaMethods: methods);
}

public sealed record ForgotPasswordRequest(
    [property: Description("Login, ou email : dans ce cas, un lien pour chacun des comptes qui ont cette adresse.")] string Identifier);

public sealed record ResetPasswordRequest(
    [property: Description("Jeton du lien reçu par email (partie `#token=` de l'adresse).")] string Token,
    [property: Description("Nouveau mot de passe, de 12 à 128 caractères.")] string Password);

public sealed record CurrentUserResponse(
    Guid UserGuid,
    string FirstName,
    string LastName,
    string Login,
    string Email,
    bool IsAdmin);

/// <summary>The user changes their own login; the current password is required.</summary>
public sealed record UpdateLoginRequest(
    [property: Description("Nouveau login : de 3 à 100 lettres sans accent, chiffres, points, tirets et tirets bas.")] string Login,
    [property: Description("Mot de passe actuel.")] string Password);
