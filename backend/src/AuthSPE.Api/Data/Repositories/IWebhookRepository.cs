using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Data.Repositories;

public interface IWebhookRepository
{
    Task<IReadOnlyList<WebhookDispatchEntity>> ClaimDueAsync(int batchSize, int leaseSeconds, CancellationToken cancellationToken);

    /// <summary>Records one attempt; on failure, <paramref name="retryAfter"/> null abandons the notification.</summary>
    Task RecordAttemptAsync(
        long webhookDeliveryId,
        bool succeeded,
        int? statusCode,
        string? error,
        TimeSpan? retryAfter,
        CancellationToken cancellationToken);

    /// <summary>False when the application is unknown, inactive or has no webhook URL.</summary>
    Task<bool> EnqueueTestAsync(Guid applicationGuid, CancellationToken cancellationToken);

    Task<IReadOnlyList<WebhookDeliveryEntity>> ListByApplicationAsync(Guid applicationGuid, int top, CancellationToken cancellationToken);
}
