namespace AuthSPE.Api.Data.Repositories;

public sealed class SessionRepository(IDbConnectionFactory connectionFactory) : ISessionRepository
{
    public Task CreateAsync(
        string tokenHash,
        Guid userGuid,
        bool isPersistent,
        int idleMinutes,
        int maxLifetimeMinutes,
        string? userAgent,
        string? ipAddress,
        CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_session_create", cancellationToken,
            DbParam.Text("p_token_hash", tokenHash, 64),
            DbParam.Uuid("p_user_guid", userGuid),
            DbParam.Boolean("p_is_persistent", isPersistent),
            DbParam.Integer("p_idle_minutes", idleMinutes),
            DbParam.Integer("p_max_lifetime_minutes", maxLifetimeMinutes),
            DbParam.Text("p_user_agent", NullIfEmpty(userAgent), 300),
            DbParam.Text("p_ip_address", NullIfEmpty(ipAddress), 45));

    public Task<SessionUser?> ValidateAsync(string tokenHash, int idleMinutes, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_session_validate",
            reader => new SessionUser(reader.Get<Guid>("user_guid"), reader.Get<bool>("is_admin")),
            cancellationToken,
            DbParam.Text("p_token_hash", tokenHash, 64),
            DbParam.Integer("p_idle_minutes", idleMinutes));

    public Task RevokeAsync(string tokenHash, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_session_revoke", cancellationToken,
            DbParam.Text("p_token_hash", tokenHash, 64));

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;
}
