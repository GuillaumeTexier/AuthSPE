using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Data.Repositories;

public interface IApplicationRepository
{
    Task<Guid> CreateAsync(
        string name,
        string url,
        string clientId,
        string clientSecretHash,
        string? webhookUrl,
        bool allowUserApi,
        IReadOnlyList<string> redirectUris,
        CancellationToken cancellationToken);

    Task<ApplicationEntity?> GetByGuidAsync(Guid applicationGuid, CancellationToken cancellationToken);

    /// <summary>Used by /oauth/authorize: the application (no secret) and its redirect URIs.</summary>
    Task<ApplicationEntity?> GetByClientIdAsync(string clientId, CancellationToken cancellationToken);

    Task UpdateAsync(
        Guid applicationGuid,
        string name,
        string url,
        string? webhookUrl,
        bool isActive,
        bool allowUserApi,
        CancellationToken cancellationToken);

    Task RegenerateSecretAsync(Guid applicationGuid, string newClientSecretHash, CancellationToken cancellationToken);

    /// <summary>Internal use only (token exchange) — includes the secret hash. Never surface via a general endpoint.</summary>
    Task<ApplicationSecretEntity?> GetSecretByClientIdAsync(string clientId, CancellationToken cancellationToken);

    Task<IReadOnlyList<ApplicationEntity>> SearchAsync(
        string? nameFilter,
        bool? isActive,
        int pageNumber,
        int pageSize,
        CancellationToken cancellationToken);

    Task DeleteAsync(Guid applicationGuid, CancellationToken cancellationToken);
}
