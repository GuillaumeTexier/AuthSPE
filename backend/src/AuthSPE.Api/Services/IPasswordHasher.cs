namespace AuthSPE.Api.Services;

public interface IPasswordHasher
{
    string Hash(string password);

    /// <summary>
    /// Checks <paramref name="password"/> against <paramref name="hash"/>, within the bounded number of
    /// concurrent hashes (throws <see cref="Auth.Protection.ServerBusyException"/> when saturated).
    /// A null hash (unknown account) costs the same time and returns false, so response time does
    /// not tell whether an account exists.
    /// </summary>
    Task<bool> VerifyAsync(string? hash, string password, CancellationToken cancellationToken);
}
