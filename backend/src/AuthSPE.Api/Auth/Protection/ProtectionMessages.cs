namespace AuthSPE.Api.Auth.Protection;

public static class ProtectionMessages
{
    /// <summary>"quelques secondes" under a minute, otherwise "1 minute", "5 minutes" (rounded up).</summary>
    public static string Delay(TimeSpan retryAfter)
    {
        if (retryAfter < TimeSpan.FromMinutes(1))
        {
            return "quelques secondes";
        }

        var minutes = Math.Max(1, (int)Math.Ceiling(retryAfter.TotalMinutes));
        return minutes == 1 ? "1 minute" : $"{minutes} minutes";
    }

    /// <summary>Retry-After header value in whole seconds, at least 1.</summary>
    public static string RetryAfterHeader(TimeSpan retryAfter) =>
        Math.Max(1, (int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
}
