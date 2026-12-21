namespace AuthSPE.Api.Models.Entities;

public sealed class ApplicationEntity
{
    public int ApplicationId { get; set; }
    public Guid ApplicationGuid { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string? WebhookUrl { get; set; }
    public bool IsActive { get; set; }
    public bool AllowUserApi { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public DateTime? ModifiedAtUtc { get; set; }
    public List<string> RedirectUris { get; set; } = [];
}

public sealed class ApplicationSecretEntity
{
    public Guid ApplicationGuid { get; set; }
    public string ClientId { get; set; } = string.Empty;
    public string ClientSecretHash { get; set; } = string.Empty;
    public bool IsActive { get; set; }
    public bool AllowUserApi { get; set; }
}
