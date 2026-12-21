using System.Data;
using Microsoft.Data.SqlClient;

namespace AuthSPE.Api.Data.Repositories;

public sealed class LoginThrottleRepository(ISqlConnectionFactory connectionFactory) : ILoginThrottleRepository
{
    public Task<int> GetLockSecondsAsync(string throttleKey, CancellationToken cancellationToken) =>
        ExecuteScalarAsync("dbo.sp_LoginThrottle_GetLock", cancellationToken, Key(throttleKey));

    public Task<int> RegisterFailureAsync(string throttleKey, int resetAfterMinutes, CancellationToken cancellationToken) =>
        ExecuteScalarAsync("dbo.sp_LoginThrottle_RegisterFailure", cancellationToken,
            Key(throttleKey),
            new SqlParameter("@ResetAfterMinutes", SqlDbType.Int) { Value = resetAfterMinutes });

    public async Task LockAsync(string throttleKey, int lockSeconds, CancellationToken cancellationToken) =>
        await ExecuteScalarAsync("dbo.sp_LoginThrottle_Lock", cancellationToken,
            Key(throttleKey),
            new SqlParameter("@LockSeconds", SqlDbType.Int) { Value = lockSeconds });

    public async Task ResetAsync(string throttleKey, CancellationToken cancellationToken) =>
        await ExecuteScalarAsync("dbo.sp_LoginThrottle_Reset", cancellationToken, Key(throttleKey));

    private static SqlParameter Key(string throttleKey) =>
        new("@ThrottleKey", SqlDbType.Char, 64) { Value = throttleKey };

    /// <summary>Runs the procedure; returns the first column of its first row as an int (0 if none).</summary>
    private async Task<int> ExecuteScalarAsync(string procedure, CancellationToken cancellationToken, params SqlParameter[] parameters)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = procedure;
        command.Parameters.AddRange(parameters);

        var result = await command.ExecuteScalarAsync(cancellationToken);
        return result is null or DBNull ? 0 : Convert.ToInt32(result);
    }
}
