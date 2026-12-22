namespace AuthSPE.Api.Mail;

public sealed record MailContent(string ToAddress, string Subject, string TextBody, string HtmlBody);

public interface IMailSender
{
    /// <summary>Sends now; throws <see cref="MailSendException"/> when the message could not be handed over.</summary>
    Task SendAsync(MailContent mail, CancellationToken cancellationToken);
}

/// <summary>
/// The message carries no email address, so it can be logged. <see cref="IsPermanent"/>: trying
/// again is useless.
/// </summary>
public sealed class MailSendException(string message, bool isPermanent) : Exception(message)
{
    public bool IsPermanent { get; } = isPermanent;
}
