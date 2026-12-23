using AuthSPE.Api.Auth;
using AuthSPE.Api.Auth.PasswordReset;
using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Mail;
using AuthSPE.Api.Models.Entities;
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
    public bool TryRequest(string identifier) =>
        mailOptions.Value.IsEnabled && queue.TryEnqueue(new PasswordResetJob.Request(identifier));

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

        var mail = await CreateMailAsync([user], cancellationToken);
        if (mail is null)
        {
            return ResetLinkOutcome.TooManyLinks;
        }

        return queue.TryEnqueue(new PasswordResetJob.Send(mail)) ? ResetLinkOutcome.Queued : ResetLinkOutcome.Unavailable;
    }

    /// <summary>
    /// Email to send for a visitor's request: one link for a login; for an address, one link for each
    /// of its accounts, in a single message. Null when no active account matches, or when they all
    /// already got their share of links.
    /// </summary>
    public async Task<MailContent?> PrepareLinksAsync(string identifier, CancellationToken cancellationToken)
    {
        identifier = identifier.Trim();
        if (identifier.Contains('@'))
        {
            return await CreateMailAsync(await users.ListActiveByEmailAsync(identifier, cancellationToken), cancellationToken);
        }

        var login = LoginName.Normalize(identifier);
        var account = LoginName.Check(login) is null ? await users.GetByLoginForAuthAsync(login, cancellationToken) : null;
        var user = account is { IsActive: true } ? await users.GetByGuidAsync(account.UserGuid, cancellationToken) : null;
        return user is null ? null : await CreateMailAsync([user], cancellationToken);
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
            await loginProtection.ResetAsync(user.Login, cancellationToken);
        }

        if (mailOptions.Value.IsEnabled)
        {
            queue.TryEnqueue(new PasswordResetJob.Send(PasswordResetEmails.PasswordChanged(user.Email, user.FirstName, user.Login)));
        }

        return true;
    }

    /// <summary>One message for accounts sharing an address; those over their quota are left out.</summary>
    private async Task<MailContent?> CreateMailAsync(IReadOnlyList<UserEntity> accounts, CancellationToken cancellationToken)
    {
        var links = new List<AccountResetLink>();
        foreach (var account in accounts)
        {
            var token = OpaqueToken.Generate();
            if (await repository.CreateAsync(
                account.UserGuid, OpaqueToken.Hash(token), _options.LifetimeMinutes * 60, _options.MaxPerHour, cancellationToken))
            {
                links.Add(new AccountResetLink(
                    account.FirstName, account.Login, PasswordResetEmails.ResetUrl(jwtOptions.Value.Issuer, token)));
            }
        }

        return links.Count > 0
            ? PasswordResetEmails.ResetLinks(accounts[0].Email, links, _options.LifetimeMinutes)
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
