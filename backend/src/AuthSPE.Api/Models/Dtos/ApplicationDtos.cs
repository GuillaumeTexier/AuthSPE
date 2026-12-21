namespace AuthSPE.Api.Models.Dtos;

public sealed record ApplicationDto(
    Guid ApplicationGuid,
    string Name,
    string Url,
    string ClientId,
    string? WebhookUrl,
    bool IsActive,
    bool AllowUserApi,
    DateTime CreatedAtUtc,
    DateTime? ModifiedAtUtc,
    IReadOnlyList<string> RedirectUris);

/// <summary>AllowUserApi: may this application call the user REST API with a client_credentials token.</summary>
public sealed record CreateApplicationRequest(
    string Name,
    string Url,
    string ClientId,
    string? WebhookUrl,
    IReadOnlyList<string> RedirectUris,
    bool AllowUserApi = false);

/// <summary>ClientSecret is returned in plain text exactly once, at creation time; only its hash is stored.</summary>
public sealed record CreateApplicationResponse(
    Guid ApplicationGuid,
    string ClientId,
    string ClientSecret);

public sealed record UpdateApplicationRequest(
    string Name,
    string Url,
    string? WebhookUrl,
    bool IsActive,
    bool AllowUserApi = false);

public sealed record RegenerateApplicationSecretResponse(string ClientSecret);

/// <summary>
/// One webhook notification. Status: pending (to be sent or retried at NextAttemptAtUtc), delivered,
/// abandoned (no attempt left, or the application no longer takes webhooks).
/// </summary>
public sealed record WebhookDeliveryDto(
    Guid EventGuid,
    string EventType,
    Guid? UserGuid,
    DateTime CreatedAtUtc,
    string Status,
    int AttemptCount,
    DateTime? LastAttemptAtUtc,
    int? LastStatusCode,
    string? LastError,
    DateTime? NextAttemptAtUtc);
