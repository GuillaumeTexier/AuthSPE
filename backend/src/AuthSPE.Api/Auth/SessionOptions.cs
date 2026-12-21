namespace AuthSPE.Api.Auth;

/// <summary>"Session" section of the configuration: lifetimes of AuthSPE's own SSO session.</summary>
public sealed class SessionOptions
{
    public const string SectionName = "Session";

    /// <summary>A normal session ends after this much inactivity (sliding expiry).</summary>
    public int IdleTimeoutMinutes { get; set; } = 480;

    /// <summary>A normal session ends after this long, whatever the activity.</summary>
    public int MaxLifetimeHours { get; set; } = 24;

    /// <summary>"Rester connecté": the session and its cookie last this long, whatever the activity.</summary>
    public int PersistentLifetimeDays { get; set; } = 30;
}
