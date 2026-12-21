using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Services;

public sealed class UserService(IUserRepository repository, IPasswordHasher passwordHasher) : IUserService
{
    private const string CurrentPasswordAlgorithm = "AspNetCoreIdentityV3";

    public async Task<CreateUserResponse> CreateAsync(CreateUserRequest request, CancellationToken cancellationToken)
    {
        var passwordHash = passwordHasher.Hash(request.Password);

        var userGuid = await repository.CreateAsync(
            request.FirstName,
            request.LastName,
            request.LicenceNumber,
            request.Email,
            passwordHash,
            CurrentPasswordAlgorithm,
            cancellationToken);

        return new CreateUserResponse(userGuid);
    }

    public async Task<UserDto?> GetByGuidAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        var entity = await repository.GetByGuidAsync(userGuid, cancellationToken);
        return entity is null ? null : ToDto(entity);
    }

    public async Task<bool> UpdateAsync(Guid userGuid, UpdateUserRequest request, CancellationToken cancellationToken)
    {
        var existing = await repository.GetByGuidAsync(userGuid, cancellationToken);
        if (existing is null)
        {
            return false;
        }

        await repository.UpdateAsync(userGuid, request.FirstName, request.LastName, request.LicenceNumber, request.Email, request.IsActive, cancellationToken);
        return true;
    }

    public async Task<bool> UpdatePasswordAsync(Guid userGuid, UpdateUserPasswordRequest request, CancellationToken cancellationToken)
    {
        var existing = await repository.GetByGuidAsync(userGuid, cancellationToken);
        if (existing is null)
        {
            return false;
        }

        var passwordHash = passwordHasher.Hash(request.Password);
        await repository.UpdatePasswordAsync(userGuid, passwordHash, CurrentPasswordAlgorithm, cancellationToken);
        return true;
    }

    public async Task<bool> SetAdminAsync(Guid userGuid, bool isAdmin, CancellationToken cancellationToken)
    {
        var existing = await repository.GetByGuidAsync(userGuid, cancellationToken);
        if (existing is null)
        {
            return false;
        }

        await repository.SetAdminAsync(userGuid, isAdmin, cancellationToken);
        return true;
    }

    public async Task<IReadOnlyList<UserDto>> SearchAsync(
        string? searchText,
        bool? isActive,
        int pageNumber,
        int pageSize,
        CancellationToken cancellationToken)
    {
        var entities = await repository.SearchAsync(searchText, isActive, pageNumber, pageSize, cancellationToken);
        return entities.Select(ToDto).ToList();
    }

    public Task DeleteAsync(Guid userGuid, CancellationToken cancellationToken)
        => repository.DeleteAsync(userGuid, cancellationToken);

    public async Task<UserAuthEntity?> VerifyCredentialsAsync(string email, string password, CancellationToken cancellationToken)
    {
        var authEntity = await repository.GetByEmailForAuthAsync(email, cancellationToken);
        if (authEntity is null || !authEntity.IsActive)
        {
            return null;
        }

        return passwordHasher.Verify(authEntity.PasswordHash, password) ? authEntity : null;
    }

    private static UserDto ToDto(UserEntity entity) => new(
        entity.UserGuid,
        entity.FirstName,
        entity.LastName,
        entity.LicenceNumber,
        entity.Email,
        entity.IsActive,
        entity.IsAdmin,
        entity.MfaEnabled,
        entity.CreatedAtUtc,
        entity.ModifiedAtUtc);
}
