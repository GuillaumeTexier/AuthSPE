using System.Text.RegularExpressions;

namespace AuthSPE.Api.Auth;

/// <summary>
/// Format of the logins users sign in with, the same as the ck_users_login constraint. No "@", so
/// that a login can never be mistaken for an email.
/// </summary>
public static partial class LoginName
{
    public const int MinLength = 3;
    public const int MaxLength = 100;

    /// <summary>Logins are stored, looked up and locked in this form only.</summary>
    public static string Normalize(string? login) => (login ?? string.Empty).Trim().ToLowerInvariant();

    /// <summary>French message when <paramref name="login"/> (normalized) is refused, null when it is accepted.</summary>
    public static string? Check(string login) => login switch
    {
        { Length: < MinLength or > MaxLength } => $"Le login doit contenir de {MinLength} à {MaxLength} caractères.",
        _ when !Pattern().IsMatch(login) =>
            "Le login ne peut contenir que des lettres sans accent, des chiffres, des points, des tirets et des tirets bas, et doit commencer et finir par une lettre ou un chiffre.",
        _ => null
    };

    [GeneratedRegex(@"\A[a-z0-9]([a-z0-9._-]*[a-z0-9])?\z", RegexOptions.CultureInvariant)]
    private static partial Regex Pattern();
}

/// <summary>Login refused when creating or changing an account. The message is French, shown as is.</summary>
public sealed class LoginNameException(string message, bool isTaken) : Exception(message)
{
    public int StatusCode { get; } = isTaken ? StatusCodes.Status409Conflict : StatusCodes.Status400BadRequest;
}
