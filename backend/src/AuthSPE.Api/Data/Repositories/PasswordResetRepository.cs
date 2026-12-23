namespace AuthSPE.Api.Data.Repositories;

public sealed class PasswordResetRepository(IDbConnectionFactory connectionFactory) : IPasswordResetRepository
{
    public Task<bool> CreateAsync(Guid userGuid, string tokenHash, int lifetimeSeconds, int maxPerHour, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<bool>("sp_password_reset_create", cancellationToken,
            DbParam.Uuid("p_user_guid", userGuid),
            DbParam.Text("p_token_hash", tokenHash, 64),
            DbParam.Integer("p_lifetime_seconds", lifetimeSeconds),
            DbParam.Integer("p_max_per_hour", maxPerHour));

    public Task<bool> IsValidAsync(string tokenHash, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<bool>("sp_password_reset_is_valid", cancellationToken,
            DbParam.Text("p_token_hash", tokenHash, 64));

    public Task<PasswordResetUser?> CompleteAsync(string tokenHash, string passwordHash, string passwordAlgorithm, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_password_reset_complete",
            reader => new PasswordResetUser(
                reader.Get<Guid>("user_guid"),
                reader.Get<string>("first_name"),
                reader.Get<string>("email"),
                reader.Get<string>("login"),
                reader.Get<bool>("mfa_enabled")),
            cancellationToken,
            DbParam.Text("p_token_hash", tokenHash, 64),
            DbParam.Text("p_password_hash", passwordHash, 500),
            DbParam.Text("p_password_algorithm", passwordAlgorithm, 50));
}
