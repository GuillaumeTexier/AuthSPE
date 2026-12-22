namespace AuthSPE.Api.Webhooks;

/// <summary>
/// Event types, as stored in the webhook_deliveries table, and the URIs that identify them in the "events"
/// claim of the signed notification (Security Event Token, RFC 8417).
/// </summary>
public static class WebhookEvents
{
    public const string UserCreated = "user-created";
    public const string UserUpdated = "user-updated";
    public const string Test = "test";

    private const string UriPrefix = "urn:authspe:event:";

    public static string ToUri(string eventType) => UriPrefix + eventType;
}
