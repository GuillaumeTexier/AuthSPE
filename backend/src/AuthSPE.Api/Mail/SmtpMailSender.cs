using System.Net.Sockets;
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Options;
using MimeKit;
using MimeKit.Utils;

namespace AuthSPE.Api.Mail;

/// <summary>One SMTP connection per message: AuthSPE sends few of them.</summary>
public sealed class SmtpMailSender(IOptions<MailOptions> options) : IMailSender
{
    private readonly MailOptions _options = options.Value;

    public async Task SendAsync(MailContent mail, CancellationToken cancellationToken)
    {
        if (!MailboxAddress.TryParse(mail.ToAddress, out var recipient))
        {
            throw new MailSendException("Invalid recipient address.", isPermanent: true);
        }

        using var message = CreateMessage(mail, recipient);
        using var client = new SmtpClient();
        client.Timeout = _options.TimeoutSeconds * 1000;

        try
        {
            await client.ConnectAsync(_options.Host, _options.Port, SocketOptions(_options.Security), cancellationToken);
            if (!string.IsNullOrEmpty(_options.UserName))
            {
                await client.AuthenticateAsync(_options.UserName, _options.Password, cancellationToken);
            }

            await client.SendAsync(message, cancellationToken);
        }
        catch (SmtpCommandException exception)
        {
            // The server's text often quotes the recipient: only the codes are kept.
            throw new MailSendException(
                $"SMTP {(int)exception.StatusCode} ({exception.ErrorCode}).",
                isPermanent: exception.ErrorCode == SmtpErrorCode.RecipientNotAccepted && (int)exception.StatusCode >= 500);
        }
        catch (Exception exception) when (exception is ProtocolException or AuthenticationException or SslHandshakeException
            or SocketException or IOException or TimeoutException or NotSupportedException)
        {
            throw new MailSendException($"{exception.GetType().Name}: {exception.Message}", isPermanent: false);
        }

        try
        {
            await client.DisconnectAsync(quit: true, cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            // The server already accepted the message: a failed goodbye must not send it twice.
        }
    }

    private MimeMessage CreateMessage(MailContent mail, MailboxAddress recipient)
    {
        var from = MailboxAddress.Parse(_options.FromAddress);
        from.Name = _options.FromName;

        var message = new MimeMessage
        {
            Subject = mail.Subject,
            // Not the machine's name, which MimeKit would use by default.
            MessageId = MimeUtils.GenerateMessageId(from.Domain),
            Body = new BodyBuilder { TextBody = mail.TextBody, HtmlBody = mail.HtmlBody }.ToMessageBody()
        };
        message.From.Add(from);
        message.To.Add(recipient);
        // RFC 3834: no out-of-office reply.
        message.Headers.Add(HeaderId.AutoSubmitted, "auto-generated");
        return message;
    }

    private static SecureSocketOptions SocketOptions(MailSecurity security) => security switch
    {
        MailSecurity.SslOnConnect => SecureSocketOptions.SslOnConnect,
        MailSecurity.StartTls => SecureSocketOptions.StartTls,
        _ => SecureSocketOptions.None
    };
}
