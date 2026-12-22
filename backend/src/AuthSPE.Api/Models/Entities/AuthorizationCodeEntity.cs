namespace AuthSPE.Api.Models.Entities;

/// <summary>A consumed authorization code, as returned by sp_authorization_code_consume.</summary>
public sealed class AuthorizationCodeEntity
{
    public string ClientId { get; set; } = string.Empty;
    public Guid UserGuid { get; set; }
    public string RedirectUri { get; set; } = string.Empty;
    public string CodeChallenge { get; set; } = string.Empty;
}
