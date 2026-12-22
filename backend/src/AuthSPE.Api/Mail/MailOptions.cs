using MimeKit;

namespace AuthSPE.Api.Mail;

public enum MailSecurity
{
    /// <summary>TLS from the first byte (port 465).</summary>
    SslOnConnect,

    /// <summary>Upgrade to TLS, mandatory: no fallback to clear text (port 587).</summary>
    StartTls,

    /// <summary>Clear text: local test server only.</summary>
    None
}

/// <summary>SMTP server and sender (section "Mail"). The password never goes in appsettings.</summary>
public sealed class MailOptions
{
    public const string SectionName = "Mail";

    /// <summary>Empty: AuthSPE sends no email, and "forgotten password" is unavailable.</summary>
    public string Host { get; set; } = string.Empty;

    public int Port { get; set; } = 465;

    public MailSecurity Security { get; set; } = MailSecurity.SslOnConnect;

    /// <summary>Empty: no SMTP authentication.</summary>
    public string UserName { get; set; } = string.Empty;

    public string Password { get; set; } = string.Empty;

    public string FromAddress { get; set; } = string.Empty;

    public string FromName { get; set; } = "Stade Poitevin Escrime";

    public int TimeoutSeconds { get; set; } = 20;

    public bool IsEnabled => !string.IsNullOrWhiteSpace(Host);

    /// <summary>Credentials are never sent in clear text: a user name requires TLS.</summary>
    public bool IsValid() =>
        !IsEnabled
        || (Port is > 0 and <= 65535
            && TimeoutSeconds > 0
            && MailboxAddress.TryParse(FromAddress, out _)
            && (string.IsNullOrEmpty(UserName) || (Security != MailSecurity.None && !string.IsNullOrEmpty(Password))));
}
