namespace AuthSPE.Api.Data.Repositories;

/// <summary>User of a valid session, as returned by sp_Session_Validate.</summary>
public sealed record SessionUser(Guid UserGuid, bool IsAdmin);

public interface ISessionRepository
{
    /// <summary>Stores the hash of a new session token; SQL Server computes its expiries.</summary>
    Task CreateAsync(
        string tokenHash,
        Guid userGuid,
        bool isPersistent,
        int idleMinutes,
        int maxLifetimeMinutes,
        string? userAgent,
        string? ipAddress,
        CancellationToken cancellationToken);

    /// <summary>
    /// Returns the session's user and slides its idle expiry; null when the session is unknown,
    /// revoked or expired, or when the user is inactive.
    /// </summary>
    Task<SessionUser?> ValidateAsync(string tokenHash, int idleMinutes, CancellationToken cancellationToken);

    Task RevokeAsync(string tokenHash, CancellationToken cancellationToken);
}
