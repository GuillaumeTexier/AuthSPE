using AuthSPE.Api.Auth;
using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Models.Entities;
using AuthSPE.Api.Webhooks;
using Npgsql;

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
        // Checked first: no costly hash for a request that will be refused.
        var login = RequestedLogin(request.Login);
        var passwordHash = passwordHasher.Hash(request.Password);

        var created = await RefuseTakenLoginAsync(() => repository.CreateAsync(
            request.FirstName,
            request.LastName,
            request.LicenceNumber,
            request.Email,
            login,
            passwordHash,
            CurrentPasswordAlgorithm,
            cancellationToken));

        // The procedures queue the webhook notifications; send them now rather than at the next poll.
        webhookSignal.Notify();
        return new CreateUserResponse(created.UserGuid, created.Login);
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

        var login = RequestedLogin(request.Login);
        await RefuseTakenLoginAsync(async () =>
        {
            await repository.UpdateAsync(
                userGuid, request.FirstName, request.LastName, request.LicenceNumber, request.Email, login, request.IsActive, cancellationToken);
            return true;
        });
        webhookSignal.Notify();
        return true;
    }

    public async Task UpdateLoginAsync(Guid userGuid, string login, CancellationToken cancellationToken)
    {
        var normalized = CheckedLogin(login);
        await RefuseTakenLoginAsync(async () =>
        {
            await repository.UpdateLoginAsync(userGuid, normalized, cancellationToken);
            return true;
        });
        webhookSignal.Notify();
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

    public async Task<CredentialCheck> VerifyCredentialsAsync(string login, string password, CancellationToken cancellationToken)
    {
        login = LoginName.Normalize(login);
        if (login.Length == 0 || string.IsNullOrEmpty(password))
        {
            return CredentialCheck.Invalid;
        }

        if (await loginProtection.GetLockAsync(login, cancellationToken) is { } retryAfter)
        {
            return new CredentialCheck(CredentialStatus.Locked, RetryAfter: retryAfter);
        }

        // Unknown or inactive account: a hash is still checked (dummy), so that the response time
        // does not tell which logins exist. A malformed login is never looked up: cut to the column
        // length, it could match an account while counting its failures under another lock.
        var authEntity = LoginName.Check(login) is null
            ? await repository.GetByLoginForAuthAsync(login, cancellationToken)
            : null;
        var usable = authEntity is { IsActive: true };
        var matches = await passwordHasher.VerifyAsync(usable ? authEntity!.PasswordHash : null, password, cancellationToken);

        if (!usable || !matches)
        {
            await loginProtection.RegisterFailureAsync(login, cancellationToken);
            return CredentialCheck.Invalid;
        }

        await loginProtection.ResetAsync(login, cancellationToken);
        return new CredentialCheck(CredentialStatus.Success, authEntity);
    }

    /// <summary>Null when none is given: the default one, or the current one.</summary>
    private static string? RequestedLogin(string? login) =>
        string.IsNullOrWhiteSpace(login) ? null : CheckedLogin(login);

    private static string CheckedLogin(string? login)
    {
        var normalized = LoginName.Normalize(login);
        return LoginName.Check(normalized) is { } refusal
            ? throw new LoginNameException(refusal, isTaken: false)
            : normalized;
    }

    private static async Task<T> RefuseTakenLoginAsync<T>(Func<Task<T>> save)
    {
        try
        {
            return await save();
        }
        catch (PostgresException e) when (e is { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: "uq_users_login" })
        {
            throw new LoginNameException("Ce login est déjà utilisé.", isTaken: true);
        }
    }

    private static UserDto ToDto(UserEntity entity) => new(
        entity.UserGuid,
        entity.FirstName,
        entity.LastName,
        entity.LicenceNumber,
        entity.Login,
        entity.Email,
        entity.IsActive,
        entity.IsAdmin,
        entity.MfaEnabled,
        entity.CreatedAtUtc,
        entity.ModifiedAtUtc);
}
