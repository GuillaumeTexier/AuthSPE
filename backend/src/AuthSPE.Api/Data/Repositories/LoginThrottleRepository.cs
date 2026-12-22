using Npgsql;

namespace AuthSPE.Api.Data.Repositories;

public sealed class LoginThrottleRepository(IDbConnectionFactory connectionFactory) : ILoginThrottleRepository
{
    public Task<int> GetLockSecondsAsync(string throttleKey, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<int>("sp_login_throttle_get_lock", cancellationToken, Key(throttleKey));

    public Task<int> RegisterFailureAsync(string throttleKey, int resetAfterMinutes, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<int>("sp_login_throttle_register_failure", cancellationToken,
            Key(throttleKey),
            DbParam.Integer("p_reset_after_minutes", resetAfterMinutes));

    public Task LockAsync(string throttleKey, int lockSeconds, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_login_throttle_lock", cancellationToken,
            Key(throttleKey),
            DbParam.Integer("p_lock_seconds", lockSeconds));

    public Task ResetAsync(string throttleKey, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_login_throttle_reset", cancellationToken, Key(throttleKey));

    private static NpgsqlParameter Key(string throttleKey) => DbParam.Text("p_throttle_key", throttleKey, 64);
}
