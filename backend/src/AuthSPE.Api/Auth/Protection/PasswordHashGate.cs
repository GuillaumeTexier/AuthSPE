using System.Threading.RateLimiting;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Auth.Protection;

/// <summary>
/// Thrown when the server refuses work it cannot take on right now (all password-hashing slots busy
/// and the queue full). Answered with 503 and Retry-After by <see cref="ProtectionApplicationBuilderExtensions"/>.
/// </summary>
public sealed class ServerBusyException() : Exception("Too many password checks in progress.");

/// <summary>
/// Bounds the number of password hashes computed at the same time. PBKDF2 is slow on purpose: a
/// flood of sign-in attempts, even spread over many IP addresses, must not take every CPU and
/// starve the rest of the service. Extra checks wait in a bounded queue, then are refused.
/// </summary>
public sealed class PasswordHashGate : IDisposable
{
    private readonly ConcurrencyLimiter _limiter;

    public PasswordHashGate(IOptions<ProtectionOptions> options)
        : this(options.Value.PasswordHashConcurrency > 0 ? options.Value.PasswordHashConcurrency : Environment.ProcessorCount,
               options.Value.PasswordHashQueueLimit)
    {
    }

    public PasswordHashGate(int concurrency, int queueLimit)
    {
        _limiter = new ConcurrencyLimiter(new ConcurrencyLimiterOptions
        {
            PermitLimit = concurrency,
            QueueLimit = queueLimit,
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst
        });
    }

    /// <summary>Runs <paramref name="work"/> once a slot is free; throws <see cref="ServerBusyException"/> if the queue is full.</summary>
    public async Task<T> RunAsync<T>(Func<T> work, CancellationToken cancellationToken)
    {
        using var lease = await _limiter.AcquireAsync(1, cancellationToken);
        if (!lease.IsAcquired)
        {
            throw new ServerBusyException();
        }

        return work();
    }

    public void Dispose() => _limiter.Dispose();
}
