using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Data.Repositories;

public interface IUserRepository
{
    /// <summary>A null <paramref name="login"/> asks for the default one (prenom.nom, numbered if taken).</summary>
    Task<CreatedUser> CreateAsync(
        string firstName,
        string lastName,
        string? licenceNumber,
        string email,
        string? login,
        string passwordHash,
        string passwordAlgorithm,
        CancellationToken cancellationToken);

    Task<UserEntity?> GetByGuidAsync(Guid userGuid, CancellationToken cancellationToken);

    /// <summary>Internal use only (login) — includes the password hash. Never surface via a general endpoint.</summary>
    Task<UserAuthEntity?> GetByLoginForAuthAsync(string login, CancellationToken cancellationToken);

    /// <summary>Every active account of an address, which a family may share.</summary>
    Task<IReadOnlyList<UserEntity>> ListActiveByEmailAsync(string email, CancellationToken cancellationToken);

    /// <summary>A null <paramref name="login"/> keeps the current one.</summary>
    Task UpdateAsync(
        Guid userGuid,
        string firstName,
        string lastName,
        string? licenceNumber,
        string email,
        string? login,
        bool isActive,
        CancellationToken cancellationToken);

    Task UpdateLoginAsync(Guid userGuid, string login, CancellationToken cancellationToken);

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

public sealed record CreatedUser(Guid UserGuid, string Login);
