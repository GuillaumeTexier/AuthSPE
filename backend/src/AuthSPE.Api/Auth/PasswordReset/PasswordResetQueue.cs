using System.Threading.Channels;
using AuthSPE.Api.Mail;

namespace AuthSPE.Api.Auth.PasswordReset;

/// <summary>Work for <see cref="PasswordResetWorker"/>.</summary>
public abstract record PasswordResetJob
{
    /// <summary>Login or email typed by a visitor: the accounts, if any, are only looked up by the worker.</summary>
    public sealed record Request(string Identifier) : PasswordResetJob;

    public sealed record Send(MailContent Mail) : PasswordResetJob;
}

/// <summary>
/// In memory on purpose: a queued email holds a usable link, which must never be written to the
/// database. If AuthSPE stops before sending, the user asks again.
/// </summary>
public sealed class PasswordResetQueue
{
    public const int Capacity = 500;

    private readonly Channel<PasswordResetJob> _channel = Channel.CreateBounded<PasswordResetJob>(Capacity);

    /// <summary>False when the queue is full.</summary>
    public bool TryEnqueue(PasswordResetJob job) => _channel.Writer.TryWrite(job);

    public IAsyncEnumerable<PasswordResetJob> ReadAllAsync(CancellationToken cancellationToken) =>
        _channel.Reader.ReadAllAsync(cancellationToken);
}
