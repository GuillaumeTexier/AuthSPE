namespace AuthSPE.Api.Auth.Protection;

/// <summary>Request limits and per-account lockout (section "Protection").</summary>
public sealed class ProtectionOptions
{
    public const string SectionName = "Protection";

    /// <summary>Requests per minute and per client IP, for every request (pages, scripts, API, OAuth).</summary>
    public int GlobalPermitPerMinute { get; set; } = 300;

    /// <summary>Per IP, on endpoints that check a password or a client secret.</summary>
    public int AuthPermitPerMinute { get; set; } = 20;

    /// <summary>Per IP, on the second login step (/api/auth/mfa/*).</summary>
    public int MfaPermitPerMinute { get; set; } = 30;

    /// <summary>Password hashes computed at the same time (PBKDF2 is CPU-heavy). 0: number of processors.</summary>
    public int PasswordHashConcurrency { get; set; }

    /// <summary>Password checks allowed to wait for a slot; beyond that the request gets a 503.</summary>
    public int PasswordHashQueueLimit { get; set; } = 100;

    /// <summary>Failures (password or second factor) allowed on one account before it is locked.</summary>
    public int LockoutFreeAttempts { get; set; } = 5;

    /// <summary>Lock after the failure that reaches <see cref="LockoutFreeAttempts"/>.</summary>
    public int LockoutFirstDelaySeconds { get; set; } = 60;

    /// <summary>Lock after the next failure.</summary>
    public int LockoutSecondDelaySeconds { get; set; } = 300;

    /// <summary>Lock after every further failure: the ceiling, a lock is never permanent.</summary>
    public int LockoutMaxDelaySeconds { get; set; } = 900;

    /// <summary>The failure count starts again after this long without a failure.</summary>
    public int LockoutResetAfterMinutes { get; set; } = 1440;

    /// <summary>Requests running longer are cancelled (504).</summary>
    public int RequestTimeoutSeconds { get; set; } = 30;

    public bool IsValid() =>
        GlobalPermitPerMinute > 0 && AuthPermitPerMinute > 0 && MfaPermitPerMinute > 0
        && PasswordHashConcurrency >= 0 && PasswordHashQueueLimit >= 0
        && LockoutFreeAttempts > 0 && LockoutFirstDelaySeconds > 0
        && LockoutSecondDelaySeconds >= LockoutFirstDelaySeconds
        && LockoutMaxDelaySeconds >= LockoutSecondDelaySeconds
        && LockoutResetAfterMinutes > 0 && RequestTimeoutSeconds > 0;

    /// <summary>
    /// Lock to apply once an account has <paramref name="failedCount"/> consecutive failures:
    /// none below the free attempts, then the first, second and maximum delays.
    /// </summary>
    public TimeSpan LockFor(int failedCount)
    {
        var beyond = failedCount - LockoutFreeAttempts;
        var seconds = beyond switch
        {
            < 0 => 0,
            0 => LockoutFirstDelaySeconds,
            1 => LockoutSecondDelaySeconds,
            _ => LockoutMaxDelaySeconds
        };
        return TimeSpan.FromSeconds(seconds);
    }
}
