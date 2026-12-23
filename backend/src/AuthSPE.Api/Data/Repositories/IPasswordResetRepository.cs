namespace AuthSPE.Api.Data.Repositories;

/// <summary>Single-use password reset links (password_resets table). Only token hashes are stored.</summary>
public interface IPasswordResetRepository
{
    /// <summary>False when the user is unknown or inactive, or already got <paramref name="maxPerHour"/> links in the last hour.</summary>
    Task<bool> CreateAsync(Guid userGuid, string tokenHash, int lifetimeSeconds, int maxPerHour, CancellationToken cancellationToken);

    Task<bool> IsValidAsync(string tokenHash, CancellationToken cancellationToken);

    /// <summary>Sets the password and closes the user's sessions; null when the link is no longer valid.</summary>
    Task<PasswordResetUser?> CompleteAsync(string tokenHash, string passwordHash, string passwordAlgorithm, CancellationToken cancellationToken);
}

/// <summary>User whose password has just been reset.</summary>
public sealed record PasswordResetUser(Guid UserGuid, string FirstName, string Email, string Login, bool MfaEnabled);
