namespace AuthSPE.Api.Models.Entities;

/// <summary>A notification taken by the dispatcher, with the application it goes to.</summary>
public sealed record WebhookDispatchEntity(
    long WebhookDeliveryId,
    Guid EventGuid,
    string EventType,
    Guid? UserGuid,
    int AttemptCount,
    string ClientId,
    string? WebhookUrl,
    bool ApplicationIsActive);

public sealed record WebhookDeliveryEntity(
    Guid EventGuid,
    string EventType,
    Guid? UserGuid,
    DateTime CreatedAtUtc,
    int AttemptCount,
    DateTime? NextAttemptAtUtc,
    DateTime? LastAttemptAtUtc,
    int? LastStatusCode,
    string? LastError,
    DateTime? DeliveredAtUtc,
    DateTime? AbandonedAtUtc);
