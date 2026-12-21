using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Data.Repositories;

public interface IUserRepository
{
    Task<Guid> CreateAsync(
        string firstName,
        string lastName,
        string? licenceNumber,
        string email,
        string passwordHash,
        string passwordAlgorithm,
        CancellationToken cancellationToken);

    Task<UserEntity?> GetByGuidAsync(Guid userGuid, CancellationToken cancellationToken);

    /// <summary>Internal use only (login) — includes the password hash. Never surface via a general endpoint.</summary>
    Task<UserAuthEntity?> GetByEmailForAuthAsync(string email, CancellationToken cancellationToken);

    Task UpdateAsync(
        Guid userGuid,
        string firstName,
        string lastName,
        string? licenceNumber,
        string email,
        bool isActive,
        CancellationToken cancellationToken);

    Task UpdatePasswordAsync(Guid userGuid, string passwordHash, string passwordAlgorithm, CancellationToken cancellationToken);

    /// <summary>Admin-only action, deliberately separate from <see cref="UpdateAsync"/>.</summary>
    Task SetAdminAsync(Guid userGuid, bool isAdmin, CancellationToken cancellationToken);

    Task<IReadOnlyList<UserEntity>> SearchAsync(
        string? searchText,
        bool? isActive,
        int pageNumber,
        int pageSize,
        CancellationToken cancellationToken);

    Task DeleteAsync(Guid userGuid, CancellationToken cancellationToken);
}
