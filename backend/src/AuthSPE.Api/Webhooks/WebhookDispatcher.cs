using System.Net.Http.Headers;
using System.Text;
using AuthSPE.Api.Auth;
using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Models.Entities;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Webhooks;

/// <summary>
/// Sends the queued user-modification notifications (webhook_deliveries table): signed JWT POSTed to
/// the application's webhook URL (push delivery in the manner of RFC 8935). Any 2xx answer counts
/// as delivered; otherwise the notification is retried after the configured delays, then abandoned.
/// Several instances may run: each notification is leased by the instance that sends it.
/// </summary>
public sealed class WebhookDispatcher(
    IServiceScopeFactory scopeFactory,
    IHttpClientFactory httpClientFactory,
    TokenService tokenService,
    WebhookSignal signal,
    IOptions<WebhookOptions> options,
    ILogger<WebhookDispatcher> logger) : BackgroundService
{
    public const string HttpClientName = "webhooks";

    private readonly WebhookOptions _options = options.Value;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            logger.LogInformation("Webhook sending is disabled (Webhooks:Enabled).");
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            var claimed = 0;
            try
            {
                claimed = await DispatchBatchAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                // Database unreachable, for instance: try again at the next poll.
                logger.LogError(exception, "Webhook dispatch failed.");
            }

            // A full batch: there may be more due right now.
            if (claimed < _options.BatchSize)
            {
                try
                {
                    await signal.WaitAsync(TimeSpan.FromSeconds(_options.PollIntervalSeconds), stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }

    private async Task<int> DispatchBatchAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var repository = scope.ServiceProvider.GetRequiredService<IWebhookRepository>();

        var batch = await repository.ClaimDueAsync(_options.BatchSize, _options.LeaseSeconds, cancellationToken);
        await Task.WhenAll(batch.Select(delivery => DeliverAsync(repository, delivery, cancellationToken)));
        return batch.Count;
    }

    private async Task DeliverAsync(IWebhookRepository repository, WebhookDispatchEntity delivery, CancellationToken cancellationToken)
    {
        if (!delivery.ApplicationIsActive || !WebhookUrl.IsValid(delivery.WebhookUrl))
        {
            // Deactivated, or URL removed since the change: nobody to notify any more.
            await repository.RecordAttemptAsync(delivery.WebhookDeliveryId, false, null,
                "Application inactive ou sans URL de webhook valide.", retryAfter: null, cancellationToken);
            return;
        }

        int? statusCode = null;
        string? error;
        try
        {
            var token = tokenService.CreateSecurityEventToken(
                delivery.ClientId, delivery.EventGuid, WebhookEvents.ToUri(delivery.EventType), delivery.UserGuid);

            using var request = new HttpRequestMessage(HttpMethod.Post, delivery.WebhookUrl)
            {
                Content = new ByteArrayContent(Encoding.ASCII.GetBytes(token))
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/secevent+jwt");

            var client = httpClientFactory.CreateClient(HttpClientName);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            statusCode = (int)response.StatusCode;
            if (response.IsSuccessStatusCode)
            {
                await repository.RecordAttemptAsync(delivery.WebhookDeliveryId, true, statusCode, null, null, cancellationToken);
                return;
            }

            error = $"Réponse HTTP {statusCode}.";
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Shutting down: the lease expires and the notification is sent again later.
            return;
        }
        catch (TaskCanceledException)
        {
            error = $"Pas de réponse en {_options.TimeoutSeconds} s.";
        }
        catch (HttpRequestException exception)
        {
            error = $"Envoi impossible : {exception.Message}";
        }

        var attemptsMade = delivery.AttemptCount + 1;
        var retryAfter = _options.RetryDelayAfter(attemptsMade);
        await repository.RecordAttemptAsync(delivery.WebhookDeliveryId, false, statusCode, error, retryAfter, cancellationToken);

        if (retryAfter is null)
        {
            logger.LogWarning("Webhook {EventGuid} to {ClientId} abandoned after {Attempts} attempts: {Error}",
                delivery.EventGuid, delivery.ClientId, attemptsMade, error);
        }
        else
        {
            logger.LogInformation("Webhook {EventGuid} to {ClientId} failed (attempt {Attempts}), retry in {RetryAfter}: {Error}",
                delivery.EventGuid, delivery.ClientId, attemptsMade, retryAfter, error);
        }
    }
}
