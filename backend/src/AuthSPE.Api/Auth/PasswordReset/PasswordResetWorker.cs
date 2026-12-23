using AuthSPE.Api.Mail;
using AuthSPE.Api.Services;

namespace AuthSPE.Api.Auth.PasswordReset;

/// <summary>
/// Looks up the accounts and sends the emails outside the HTTP request, whose duration therefore
/// never tells whether an account exists. Never logs a login, an address or a link.
/// </summary>
public sealed class PasswordResetWorker(
    PasswordResetQueue queue,
    IServiceScopeFactory scopeFactory,
    IMailSender mailSender,
    ILogger<PasswordResetWorker> logger) : BackgroundService
{
    /// <summary>Several consumers: a slow or retried email does not hold up the others.</summary>
    private const int Consumers = 4;

    private static readonly TimeSpan[] RetryDelays = [TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(30)];

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Task.WhenAll(Enumerable.Range(0, Consumers).Select(_ => ConsumeAsync(stoppingToken)));

    private async Task ConsumeAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var job in queue.ReadAllAsync(stoppingToken))
            {
                try
                {
                    await ProcessAsync(job, stoppingToken);
                }
                catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
                {
                    logger.LogError(exception, "Password reset request failed.");
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Shutting down.
        }
    }

    private async Task ProcessAsync(PasswordResetJob job, CancellationToken cancellationToken)
    {
        var mail = job switch
        {
            PasswordResetJob.Request request => await PrepareAsync(request.Identifier, cancellationToken),
            PasswordResetJob.Send send => send.Mail,
            _ => null
        };

        if (mail is not null)
        {
            await SendAsync(mail, cancellationToken);
        }
    }

    private async Task<MailContent?> PrepareAsync(string identifier, CancellationToken cancellationToken)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<PasswordResetService>().PrepareLinksAsync(identifier, cancellationToken);
    }

    private async Task SendAsync(MailContent mail, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                await mailSender.SendAsync(mail, cancellationToken);
                return;
            }
            catch (MailSendException exception)
            {
                if (exception.IsPermanent || attempt >= RetryDelays.Length)
                {
                    logger.LogError("Email abandoned after {Attempts} attempts: {Error}", attempt + 1, exception.Message);
                    return;
                }

                logger.LogWarning("Email not sent (attempt {Attempts}), retry in {RetryAfter}: {Error}",
                    attempt + 1, RetryDelays[attempt], exception.Message);
            }

            await Task.Delay(RetryDelays[attempt], cancellationToken);
        }
    }
}
