using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Services;

public interface IUserService
{
    Task<CreateUserResponse> CreateAsync(CreateUserRequest request, CancellationToken cancellationToken);
    Task<UserDto?> GetByGuidAsync(Guid userGuid, CancellationToken cancellationToken);
    Task<bool> UpdateAsync(Guid userGuid, UpdateUserRequest request, CancellationToken cancellationToken);
    Task<bool> UpdatePasswordAsync(Guid userGuid, UpdateUserPasswordRequest request, CancellationToken cancellationToken);

    /// <summary>Admin-only. Returns false when the user does not exist.</summary>
    Task<bool> SetAdminAsync(Guid userGuid, bool isAdmin, CancellationToken cancellationToken);

    Task<IReadOnlyList<UserDto>> SearchAsync(
        string? searchText,
        bool? isActive,
        int pageNumber,
        int pageSize,
        CancellationToken cancellationToken);

    Task DeleteAsync(Guid userGuid, CancellationToken cancellationToken);

    /// <summary>
    /// Checks email and password, within the per-account lockout: a locked identifier is refused
    /// without checking the password. Success carries the user (internal projection, never
    /// serialized); Invalid does not say why (unknown, inactive or wrong password).
    /// </summary>
    Task<CredentialCheck> VerifyCredentialsAsync(string email, string password, CancellationToken cancellationToken);
}

public enum CredentialStatus
{
    Success,
    Invalid,

    /// <summary>Too many recent failures on this identifier: try again after <see cref="CredentialCheck.RetryAfter"/>.</summary>
    Locked
}

public sealed record CredentialCheck(CredentialStatus Status, UserAuthEntity? User = null, TimeSpan RetryAfter = default)
{
    public static readonly CredentialCheck Invalid = new(CredentialStatus.Invalid);
}
