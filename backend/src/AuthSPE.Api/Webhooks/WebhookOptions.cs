using System.Globalization;

namespace AuthSPE.Api.Webhooks;

/// <summary>Sending of the user-modification webhooks (section "Webhooks").</summary>
public sealed class WebhookOptions
{
    public const string SectionName = "Webhooks";

    /// <summary>Off: notifications are still queued in the database, but not sent by this instance.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Check for due notifications at least this often (a user change wakes the dispatcher at once).</summary>
    public int PollIntervalSeconds { get; set; } = 5;

    public int BatchSize { get; set; } = 20;

    /// <summary>The application has this long to answer.</summary>
    public int TimeoutSeconds { get; set; } = 10;

    /// <summary>Time a dispatcher holds a notification it is sending: another instance waits for it.</summary>
    public int LeaseSeconds { get; set; } = 60;

    /// <summary>
    /// Waits before each retry, comma-separated seconds: by default 1 min, 5 min, 30 min, 2 h, 12 h,
    /// that is six attempts in all, then the notification is abandoned.
    /// </summary>
    public string RetryDelaysSeconds { get; set; } = "60,300,1800,7200,43200";

    public IReadOnlyList<TimeSpan> ParseRetryDelays() =>
        RetryDelaysSeconds.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(value => int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds > 0
                ? TimeSpan.FromSeconds(seconds)
                : throw new InvalidOperationException($"Webhooks:RetryDelaysSeconds: \"{value}\" is not a positive number of seconds."))
            .ToList();

    /// <summary>Wait before the next attempt once <paramref name="attemptsMade"/> attempts failed; null: give up.</summary>
    public TimeSpan? RetryDelayAfter(int attemptsMade)
    {
        var delays = ParseRetryDelays();
        return attemptsMade >= 1 && attemptsMade <= delays.Count ? delays[attemptsMade - 1] : null;
    }

    public bool IsValid()
    {
        try
        {
            ParseRetryDelays();
        }
        catch (InvalidOperationException)
        {
            return false;
        }

        return PollIntervalSeconds > 0 && BatchSize > 0 && TimeoutSeconds > 0 && LeaseSeconds > TimeoutSeconds;
    }
}
