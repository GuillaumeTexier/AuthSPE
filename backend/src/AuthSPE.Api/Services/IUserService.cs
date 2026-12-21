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
    /// Checks email and password. Returns the user (internal projection, never serialized) when the
    /// account exists, is active and the password matches; otherwise null, whatever the reason.
    /// </summary>
    Task<UserAuthEntity?> VerifyCredentialsAsync(string email, string password, CancellationToken cancellationToken);
}
