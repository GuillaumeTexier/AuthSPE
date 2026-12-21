using System.ComponentModel;

namespace AuthSPE.Api.Models.Dtos;

public sealed record ApplicationDto(
    Guid ApplicationGuid,
    string Name,
    [property: Description("Adresse de l'application ; aussi acceptée comme post_logout_redirect_uri.")] string Url,
    string ClientId,
    [property: Description("Adresse qui reçoit les notifications de création et de modification des utilisateurs, ou null.")] string? WebhookUrl,
    [property: Description("false : l'application ne peut plus connecter d'utilisateurs ni obtenir de jetons.")] bool IsActive,
    [property: Description("Peut appeler l'API utilisateurs avec un jeton client_credentials.")] bool AllowUserApi,
    DateTime CreatedAtUtc,
    DateTime? ModifiedAtUtc,
    [property: Description("Adresses de retour autorisées pour /oauth/authorize, comparées à l'identique.")] IReadOnlyList<string> RedirectUris);

/// <summary>AllowUserApi: may this application call the user REST API with a client_credentials token.</summary>
public sealed record CreateApplicationRequest(
    string Name,
    [property: Description("Adresse de l'application ; aussi acceptée comme post_logout_redirect_uri.")] string Url,
    [property: Description("Identifiant public de l'application, unique.")] string ClientId,
    [property: Description("Adresse http(s) complète qui recevra les notifications, ou null.")] string? WebhookUrl,
    [property: Description("Adresses de retour autorisées pour /oauth/authorize, comparées à l'identique.")] IReadOnlyList<string> RedirectUris,
    [property: Description("Peut appeler l'API utilisateurs avec un jeton client_credentials.")] bool AllowUserApi = false);

/// <summary>ClientSecret is returned in plain text exactly once, at creation time; only its hash is stored.</summary>
public sealed record CreateApplicationResponse(
    Guid ApplicationGuid,
    string ClientId,
    [property: Description("Secret du client, affiché cette seule fois.")] string ClientSecret);

public sealed record UpdateApplicationRequest(
    string Name,
    string Url,
    string? WebhookUrl,
    bool IsActive,
    bool AllowUserApi = false);

public sealed record RegenerateApplicationSecretResponse(
    [property: Description("Nouveau secret du client, affiché cette seule fois.")] string ClientSecret);

/// <summary>
/// One webhook notification. Status: pending (to be sent or retried at NextAttemptAtUtc), delivered,
/// abandoned (no attempt left, or the application no longer takes webhooks).
/// </summary>
public sealed record WebhookDeliveryDto(
    Guid EventGuid,
    [property: Description("user-created, user-updated ou test.")] string EventType,
    [property: Description("Utilisateur concerné, null pour un test.")] Guid? UserGuid,
    DateTime CreatedAtUtc,
    [property: Description("pending (à envoyer ou à réessayer), delivered ou abandoned.")] string Status,
    int AttemptCount,
    DateTime? LastAttemptAtUtc,
    [property: Description("Code HTTP de la dernière réponse de l'application.")] int? LastStatusCode,
    [property: Description("Erreur réseau ou délai dépassé lors du dernier essai.")] string? LastError,
    DateTime? NextAttemptAtUtc);
