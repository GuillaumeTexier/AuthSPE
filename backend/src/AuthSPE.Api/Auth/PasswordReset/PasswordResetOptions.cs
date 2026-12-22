namespace AuthSPE.Api.Auth.PasswordReset;

/// <summary>"Forgotten password" links (section "PasswordReset").</summary>
public sealed class PasswordResetOptions
{
    public const string SectionName = "PasswordReset";

    public int LifetimeMinutes { get; set; } = 30;

    /// <summary>Links sent to one account per hour, whoever asks: nobody can flood a member's mailbox.</summary>
    public int MaxPerHour { get; set; } = 3;

    public bool IsValid() => LifetimeMinutes is > 0 and <= 1440 && MaxPerHour > 0;
}
