using System.Security.Cryptography;
using System.Text;
using AuthSPE.Api.Auth.Protection;
using AuthSPE.Api.Data.Repositories;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Services;

/// <summary>
/// Temporary, progressive lock of one login identifier after repeated failures (password or second
/// factor), whatever the IP addresses they come from. Works the same for unknown emails, so a lock
/// never reveals whether an account exists. Never permanent: see <see cref="ProtectionOptions.LockFor"/>.
/// </summary>
public sealed class LoginProtectionService(
    ILoginThrottleRepository repository,
    IOptions<ProtectionOptions> options,
    ILogger<LoginProtectionService> logger)
{
    private readonly ProtectionOptions _options = options.Value;

    /// <summary>Time left on the lock of <paramref name="email"/>, or null when it may try now.</summary>
    public async Task<TimeSpan?> GetLockAsync(string email, CancellationToken cancellationToken)
    {
        var seconds = await repository.GetLockSecondsAsync(KeyFor(email), cancellationToken);
        return seconds > 0 ? TimeSpan.FromSeconds(seconds) : null;
    }

    public async Task RegisterFailureAsync(string email, CancellationToken cancellationToken)
    {
        var key = KeyFor(email);
        var failedCount = await repository.RegisterFailureAsync(key, _options.LockoutResetAfterMinutes, cancellationToken);
        var lockDuration = _options.LockFor(failedCount);
        if (lockDuration > TimeSpan.Zero)
        {
            await repository.LockAsync(key, (int)lockDuration.TotalSeconds, cancellationToken);
            // Hash prefix only: logs must not collect the emails being tried.
            logger.LogWarning("Login identifier {ThrottleKey} locked for {LockSeconds} s after {FailedCount} failures.",
                key[..8], (int)lockDuration.TotalSeconds, failedCount);
        }
    }

    public Task ResetAsync(string email, CancellationToken cancellationToken) =>
        repository.ResetAsync(KeyFor(email), cancellationToken);

    /// <summary>Lowercase hex SHA-256 of the trimmed, lowercased email (UTF-8).</summary>
    public static string KeyFor(string? email) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes((email ?? string.Empty).Trim().ToLowerInvariant())));

    /// <summary>French message for a 429, e.g. "Trop de tentatives sur ce compte. Réessayez dans 5 minutes."</summary>
    public static string LockedMessage(TimeSpan retryAfter) =>
        $"Trop de tentatives sur ce compte. Réessayez dans {ProtectionMessages.Delay(retryAfter)}.";
}
