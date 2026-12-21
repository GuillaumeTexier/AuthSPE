using AuthSPE.Api.Auth.Protection;
using Microsoft.AspNetCore.Identity;

namespace AuthSPE.Api.Services;

/// <summary>
/// Wraps ASP.NET Core Identity's PasswordHasher (PBKDF2, salted, versioned) used for both user
/// passwords and application client secrets. SQL Server only ever stores the resulting opaque hash.
/// </summary>
public sealed class PasswordHasher(PasswordHashGate gate) : IPasswordHasher
{
    private static readonly PasswordHasher<object> Inner = new();
    private static readonly object HasherUser = new();

    /// <summary>Hash of a random value nobody knows, checked when there is no real hash to check.</summary>
    private static readonly Lazy<string> DummyHash = new(() => Inner.HashPassword(HasherUser, Guid.NewGuid().ToString()));

    public string Hash(string password) => Inner.HashPassword(HasherUser, password);

    public Task<bool> VerifyAsync(string? hash, string password, CancellationToken cancellationToken) =>
        gate.RunAsync(() =>
        {
            var result = Inner.VerifyHashedPassword(HasherUser, hash ?? DummyHash.Value, password ?? string.Empty);
            return hash is not null
                && result is PasswordVerificationResult.Success or PasswordVerificationResult.SuccessRehashNeeded;
        }, cancellationToken);
}
