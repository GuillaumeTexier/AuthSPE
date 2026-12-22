namespace AuthSPE.Api.Auth;

/// <summary>Length only, as NIST SP 800-63B advises: no composition rules.</summary>
public static class PasswordPolicy
{
    public const int MinLength = 12;

    /// <summary>Keeps the cost of hashing bounded.</summary>
    public const int MaxLength = 128;

    /// <summary>French message when <paramref name="password"/> is refused, null when it is accepted.</summary>
    public static string? Check(string? password) => password switch
    {
        null or { Length: < MinLength } => $"Le mot de passe doit contenir au moins {MinLength} caractères.",
        { Length: > MaxLength } => $"Le mot de passe ne doit pas dépasser {MaxLength} caractères.",
        _ => null
    };
}
