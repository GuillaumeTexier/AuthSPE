using Microsoft.AspNetCore.Identity;

namespace AuthSPE.Api.Services;

/// <summary>
/// Wraps ASP.NET Core Identity's PasswordHasher (PBKDF2, salted, versioned) used for both user
/// passwords and application client secrets. SQL Server only ever stores the resulting opaque hash.
/// </summary>
public sealed class PasswordHasher : IPasswordHasher
{
    private static readonly Microsoft.AspNetCore.Identity.PasswordHasher<object> Inner = new();
    private static readonly object HasherUser = new();

    public string Hash(string password) => Inner.HashPassword(HasherUser, password);

    public bool Verify(string hash, string password)
    {
        var result = Inner.VerifyHashedPassword(HasherUser, hash, password);
        return result is PasswordVerificationResult.Success or PasswordVerificationResult.SuccessRehashNeeded;
    }
}
