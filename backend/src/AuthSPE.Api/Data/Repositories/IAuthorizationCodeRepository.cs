using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Data.Repositories;

public interface IAuthorizationCodeRepository
{
    /// <summary>Stores the hash of a new code; SQL Server computes its expiry from <paramref name="lifetimeSeconds"/>.</summary>
    Task CreateAsync(
        string codeHash,
        string clientId,
        Guid userGuid,
        string redirectUri,
        string codeChallenge,
        int lifetimeSeconds,
        CancellationToken cancellationToken);

    /// <summary>Marks the code as used and returns it; null when unknown, already used or expired.</summary>
    Task<AuthorizationCodeEntity?> ConsumeAsync(string codeHash, CancellationToken cancellationToken);
}
