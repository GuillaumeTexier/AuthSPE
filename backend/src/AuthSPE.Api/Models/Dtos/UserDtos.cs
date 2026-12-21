namespace AuthSPE.Api.Models.Dtos;

public sealed record UserDto(
    Guid UserGuid,
    string FirstName,
    string LastName,
    string? LicenceNumber,
    string Email,
    bool IsActive,
    bool IsAdmin,
    bool MfaEnabled,
    DateTime CreatedAtUtc,
    DateTime? ModifiedAtUtc);

public sealed record CreateUserRequest(
    string FirstName,
    string LastName,
    string? LicenceNumber,
    string Email,
    string Password);

public sealed record CreateUserResponse(Guid UserGuid);

public sealed record UpdateUserRequest(
    string FirstName,
    string LastName,
    string? LicenceNumber,
    string Email,
    bool IsActive);

public sealed record UpdateUserPasswordRequest(string Password);

/// <summary>Admin-only: granting admin rights is never part of <see cref="UpdateUserRequest"/>.</summary>
public sealed record SetUserAdminRequest(bool IsAdmin);

/// <summary>
/// ReturnUrl is optional: a local path to go back to after login (e.g. /oauth/authorize?...).
/// RememberMe ("Rester connecté") opens a persistent session whose cookie survives the browser closing.
/// </summary>
public sealed record LoginRequest(string Email, string Password, string? ReturnUrl = null, bool RememberMe = false);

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
    string? RedirectUrl,
    bool MfaRequired = false,
    IReadOnlyList<string>? MfaMethods = null)
{
    public static LoginResponse MfaPending(IReadOnlyList<string> methods) =>
        new(null, null, null, null, false, null, MfaRequired: true, MfaMethods: methods);
}

public sealed record CurrentUserResponse(
    Guid UserGuid,
    string FirstName,
    string LastName,
    string Email,
    bool IsAdmin);
