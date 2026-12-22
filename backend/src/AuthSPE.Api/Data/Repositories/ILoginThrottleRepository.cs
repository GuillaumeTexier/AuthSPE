namespace AuthSPE.Api.Data.Repositories;

/// <summary>Per-account failure counting (login_throttle table). Keys are SHA-256 hashes, never emails.</summary>
public interface ILoginThrottleRepository
{
    /// <summary>Seconds left on the lock, 0 when not locked.</summary>
    Task<int> GetLockSecondsAsync(string throttleKey, CancellationToken cancellationToken);

    /// <summary>Counts one failure; returns the number of consecutive failures.</summary>
    Task<int> RegisterFailureAsync(string throttleKey, int resetAfterMinutes, CancellationToken cancellationToken);

    Task LockAsync(string throttleKey, int lockSeconds, CancellationToken cancellationToken);

    Task ResetAsync(string throttleKey, CancellationToken cancellationToken);
}
