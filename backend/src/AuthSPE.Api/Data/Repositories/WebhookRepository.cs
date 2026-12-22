using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Data.Repositories;

public sealed class WebhookRepository(IDbConnectionFactory connectionFactory) : IWebhookRepository
{
    public Task<IReadOnlyList<WebhookDispatchEntity>> ClaimDueAsync(int batchSize, int leaseSeconds, CancellationToken cancellationToken) =>
        connectionFactory.QueryFunctionAsync("sp_webhook_delivery_claim_due",
            reader => new WebhookDispatchEntity(
                reader.Get<long>("webhook_delivery_id"),
                reader.Get<Guid>("event_guid"),
                reader.Get<string>("event_type"),
                reader.Get<Guid?>("user_guid"),
                reader.Get<int>("attempt_count"),
                reader.Get<string>("client_id"),
                reader.Get<string?>("webhook_url"),
                reader.Get<bool>("application_is_active")),
            cancellationToken,
            DbParam.Integer("p_batch_size", batchSize),
            DbParam.Integer("p_lease_seconds", leaseSeconds));

    public Task RecordAttemptAsync(
        long webhookDeliveryId,
        bool succeeded,
        int? statusCode,
        string? error,
        TimeSpan? retryAfter,
        CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_webhook_delivery_record_attempt", cancellationToken,
            DbParam.BigInt("p_webhook_delivery_id", webhookDeliveryId),
            DbParam.Boolean("p_succeeded", succeeded),
            DbParam.Integer("p_status_code", statusCode),
            DbParam.Text("p_error", error, 400),
            DbParam.Integer("p_retry_after_seconds", retryAfter is { } delay ? (int)delay.TotalSeconds : null));

    public Task<bool> EnqueueTestAsync(Guid applicationGuid, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<bool>("sp_webhook_delivery_enqueue_test", cancellationToken,
            DbParam.Uuid("p_application_guid", applicationGuid));

    public Task<IReadOnlyList<WebhookDeliveryEntity>> ListByApplicationAsync(Guid applicationGuid, int top, CancellationToken cancellationToken) =>
        connectionFactory.QueryFunctionAsync("sp_webhook_delivery_list_by_application",
            reader => new WebhookDeliveryEntity(
                reader.Get<Guid>("event_guid"),
                reader.Get<string>("event_type"),
                reader.Get<Guid?>("user_guid"),
                reader.Get<DateTime>("created_at_utc"),
                reader.Get<int>("attempt_count"),
                reader.Get<DateTime?>("next_attempt_at_utc"),
                reader.Get<DateTime?>("last_attempt_at_utc"),
                reader.Get<int?>("last_status_code"),
                reader.Get<string?>("last_error"),
                reader.Get<DateTime?>("delivered_at_utc"),
                reader.Get<DateTime?>("abandoned_at_utc")),
            cancellationToken,
            DbParam.Uuid("p_application_guid", applicationGuid),
            DbParam.Integer("p_top", top));
}
