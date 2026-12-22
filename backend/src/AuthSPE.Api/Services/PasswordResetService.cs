using AuthSPE.Api.Auth;
using AuthSPE.Api.Auth.PasswordReset;
using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Mail;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Services;

/// <summary>
/// "Forgotten password": a single-use link sent to the account's email, then a new password. The
/// second factor, if any, is untouched and still required at the next sign-in.
/// </summary>
public sealed class PasswordResetService(
    IPasswordResetRepository repository,
    IUserRepository users,
    IPasswordHasher passwordHasher,
    LoginProtectionService loginProtection,
    PasswordResetQueue queue,
    IOptions<PasswordResetOptions> options,
    IOptions<MailOptions> mailOptions,
    IOptions<JwtOptions> jwtOptions)
{
    private readonly PasswordResetOptions _options = options.Value;

    /// <summary>
    /// Visitor's request. False only when emails cannot be sent (disabled, queue full): the answer
    /// never depends on the account.
    /// </summary>
    public bool TryRequest(string email) =>
        mailOptions.Value.IsEnabled && queue.TryEnqueue(new PasswordResetJob.Request(email));

    /// <summary>Administrator's request, for a known user: says what happened.</summary>
    public async Task<ResetLinkOutcome> SendLinkAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        if (!mailOptions.Value.IsEnabled)
        {
            return ResetLinkOutcome.Unavailable;
        }

        var user = await users.GetByGuidAsync(userGuid, cancellationToken);
        if (user is null)
        {
            return ResetLinkOutcome.UnknownUser;
        }

        if (!user.IsActive)
        {
            return ResetLinkOutcome.InactiveUser;
        }

        var mail = await CreateLinkAsync(user.UserGuid, user.Email, user.FirstName, cancellationToken);
        if (mail is null)
        {
            return ResetLinkOutcome.TooManyLinks;
        }

        return queue.TryEnqueue(new PasswordResetJob.Send(mail)) ? ResetLinkOutcome.Queued : ResetLinkOutcome.Unavailable;
    }

    /// <summary>
    /// Email to send for a visitor's request; null when no active account has this address, or when
    /// it already got its share of links.
    /// </summary>
    public async Task<MailContent?> PrepareLinkAsync(string email, CancellationToken cancellationToken)
    {
        var user = await users.GetByEmailForAuthAsync(email.Trim(), cancellationToken);
        return user is { IsActive: true }
            ? await CreateLinkAsync(user.UserGuid, user.Email, user.FirstName, cancellationToken)
            : null;
    }

    /// <summary>False when the link is unknown, used, expired, or no longer matches the account.</summary>
    public async Task<bool> CompleteAsync(string token, string newPassword, CancellationToken cancellationToken)
    {
        // Checked first: hashing is costly, and must not be available to whoever sends random tokens.
        var tokenHash = OpaqueToken.Hash(token);
        if (!await repository.IsValidAsync(tokenHash, cancellationToken))
        {
            return false;
        }

        var user = await repository.CompleteAsync(
            tokenHash, passwordHasher.Hash(newPassword), UserService.CurrentPasswordAlgorithm, cancellationToken);
        if (user is null)
        {
            return false;
        }

        // Someone who failed too often before resetting may sign in at once. Not with a second factor:
        // its failures share the same count, which mailbox access alone must not be able to clear.
        if (!user.MfaEnabled)
        {
            await loginProtection.ResetAsync(user.Email, cancellationToken);
        }

        if (mailOptions.Value.IsEnabled)
        {
            queue.TryEnqueue(new PasswordResetJob.Send(PasswordResetEmails.PasswordChanged(user.Email, user.FirstName)));
        }

        return true;
    }

    private async Task<MailContent?> CreateLinkAsync(Guid userGuid, string email, string firstName, CancellationToken cancellationToken)
    {
        var token = OpaqueToken.Generate();
        var created = await repository.CreateAsync(
            userGuid, OpaqueToken.Hash(token), _options.LifetimeMinutes * 60, _options.MaxPerHour, cancellationToken);

        return created
            ? PasswordResetEmails.ResetLink(
                email, firstName, PasswordResetEmails.ResetUrl(jwtOptions.Value.Issuer, token), _options.LifetimeMinutes)
            : null;
    }
}

public enum ResetLinkOutcome
{
    Queued,
    UnknownUser,
    InactiveUser,
    TooManyLinks,

    /// <summary>Emails are disabled, or too many are waiting.</summary>
    Unavailable
}
