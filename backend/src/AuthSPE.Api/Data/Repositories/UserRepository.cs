using AuthSPE.Api.Auth;
using AuthSPE.Api.Models.Entities;
using Npgsql;

namespace AuthSPE.Api.Data.Repositories;

public sealed class UserRepository(IDbConnectionFactory connectionFactory) : IUserRepository
{
    public async Task<CreatedUser> CreateAsync(
        string firstName,
        string lastName,
        string? licenceNumber,
        string email,
        string? login,
        string passwordHash,
        string passwordAlgorithm,
        CancellationToken cancellationToken) =>
        (await connectionFactory.QueryFirstFunctionAsync("sp_user_create",
            reader => new CreatedUser(reader.Get<Guid>("user_guid"), reader.Get<string>("login")),
            cancellationToken,
            DbParam.Text("p_first_name", firstName, 100),
            DbParam.Text("p_last_name", lastName, 100),
            DbParam.Text("p_licence_number", licenceNumber, 50),
            DbParam.Text("p_email", email, 256),
            DbParam.Text("p_login", login, LoginName.MaxLength),
            DbParam.Text("p_password_hash", passwordHash, 500),
            DbParam.Text("p_password_algorithm", passwordAlgorithm, 50)))!;

    public Task<UserEntity?> GetByGuidAsync(Guid userGuid, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_user_get_by_guid", MapUser, cancellationToken,
            DbParam.Uuid("p_user_guid", userGuid));

    public Task<UserAuthEntity?> GetByLoginForAuthAsync(string login, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_user_get_by_login_for_auth",
            reader => new UserAuthEntity
            {
                UserId = reader.Get<int>("user_id"),
                UserGuid = reader.Get<Guid>("user_guid"),
                FirstName = reader.Get<string>("first_name"),
                LastName = reader.Get<string>("last_name"),
                Email = reader.Get<string>("email"),
                Login = reader.Get<string>("login"),
                PasswordHash = reader.Get<string>("password_hash"),
                PasswordAlgorithm = reader.Get<string>("password_algorithm"),
                IsActive = reader.Get<bool>("is_active"),
                IsAdmin = reader.Get<bool>("is_admin")
            },
            cancellationToken,
            DbParam.Text("p_login", login, LoginName.MaxLength));

    public Task<IReadOnlyList<UserEntity>> ListActiveByEmailAsync(string email, CancellationToken cancellationToken) =>
        connectionFactory.QueryFunctionAsync("sp_user_list_active_by_email", MapUser, cancellationToken,
            DbParam.Text("p_email", email, 256));

    public Task UpdateAsync(
        Guid userGuid,
        string firstName,
        string lastName,
        string? licenceNumber,
        string email,
        string? login,
        bool isActive,
        CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_user_update", cancellationToken,
            DbParam.Uuid("p_user_guid", userGuid),
            DbParam.Text("p_first_name", firstName, 100),
            DbParam.Text("p_last_name", lastName, 100),
            DbParam.Text("p_licence_number", licenceNumber, 50),
            DbParam.Text("p_email", email, 256),
            DbParam.Text("p_login", login, LoginName.MaxLength),
            DbParam.Boolean("p_is_active", isActive));

    public Task UpdateLoginAsync(Guid userGuid, string login, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_user_update_login", cancellationToken,
            DbParam.Uuid("p_user_guid", userGuid),
            DbParam.Text("p_login", login, LoginName.MaxLength));

    public Task UpdatePasswordAsync(Guid userGuid, string passwordHash, string passwordAlgorithm, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_user_update_password", cancellationToken,
            DbParam.Uuid("p_user_guid", userGuid),
            DbParam.Text("p_password_hash", passwordHash, 500),
            DbParam.Text("p_password_algorithm", passwordAlgorithm, 50));

    public Task SetAdminAsync(Guid userGuid, bool isAdmin, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_user_set_admin", cancellationToken,
            DbParam.Uuid("p_user_guid", userGuid),
            DbParam.Boolean("p_is_admin", isAdmin));

    public Task<IReadOnlyList<UserEntity>> SearchAsync(
        string? searchText,
        bool? isActive,
        int pageNumber,
        int pageSize,
        CancellationToken cancellationToken) =>
        connectionFactory.QueryFunctionAsync("sp_user_search", MapUser, cancellationToken,
            DbParam.Text("p_search_text", searchText, 200),
            DbParam.Boolean("p_is_active", isActive),
            DbParam.Integer("p_page_number", pageNumber),
            DbParam.Integer("p_page_size", pageSize));

    public Task DeleteAsync(Guid userGuid, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_user_delete", cancellationToken,
            DbParam.Uuid("p_user_guid", userGuid));

    private static UserEntity MapUser(NpgsqlDataReader reader) => new()
    {
        UserId = reader.Get<int>("user_id"),
        UserGuid = reader.Get<Guid>("user_guid"),
        FirstName = reader.Get<string>("first_name"),
        LastName = reader.Get<string>("last_name"),
        LicenceNumber = reader.Get<string?>("licence_number"),
        Email = reader.Get<string>("email"),
        Login = reader.Get<string>("login"),
        IsActive = reader.Get<bool>("is_active"),
        IsAdmin = reader.Get<bool>("is_admin"),
        MfaEnabled = reader.Get<bool>("mfa_enabled"),
        CreatedAtUtc = reader.Get<DateTime>("created_at_utc"),
        ModifiedAtUtc = reader.Get<DateTime?>("modified_at_utc")
    };
}
