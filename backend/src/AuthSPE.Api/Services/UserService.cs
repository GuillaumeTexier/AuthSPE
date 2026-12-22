using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Models.Entities;
using AuthSPE.Api.Webhooks;

namespace AuthSPE.Api.Services;

public sealed class UserService(
    IUserRepository repository,
    IPasswordHasher passwordHasher,
    LoginProtectionService loginProtection,
    WebhookSignal webhookSignal) : IUserService
{
    internal const string CurrentPasswordAlgorithm = "AspNetCoreIdentityV3";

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

        // The procedures queue the webhook notifications; send them now rather than at the next poll.
        webhookSignal.Notify();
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
        webhookSignal.Notify();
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

    public async Task DeleteAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        await repository.DeleteAsync(userGuid, cancellationToken);
        webhookSignal.Notify();
    }

    public async Task<CredentialCheck> VerifyCredentialsAsync(string email, string password, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrEmpty(password))
        {
            return CredentialCheck.Invalid;
        }

        if (await loginProtection.GetLockAsync(email, cancellationToken) is { } retryAfter)
        {
            return new CredentialCheck(CredentialStatus.Locked, RetryAfter: retryAfter);
        }

        // Unknown or inactive account: a hash is still checked (dummy), so that the response time
        // does not tell which emails are registered.
        var authEntity = await repository.GetByEmailForAuthAsync(email, cancellationToken);
        var usable = authEntity is { IsActive: true };
        var matches = await passwordHasher.VerifyAsync(usable ? authEntity!.PasswordHash : null, password, cancellationToken);

        if (!usable || !matches)
        {
            await loginProtection.RegisterFailureAsync(email, cancellationToken);
            return CredentialCheck.Invalid;
        }

        await loginProtection.ResetAsync(email, cancellationToken);
        return new CredentialCheck(CredentialStatus.Success, authEntity);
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
