using AuthSPE.Api.Models.Entities;
using Npgsql;

namespace AuthSPE.Api.Data.Repositories;

public sealed class ApplicationRepository(IDbConnectionFactory connectionFactory) : IApplicationRepository
{
    public Task<Guid> CreateAsync(
        string name,
        string url,
        string clientId,
        string clientSecretHash,
        string? webhookUrl,
        bool allowUserApi,
        IReadOnlyList<string> redirectUris,
        CancellationToken cancellationToken) =>
        connectionFactory.ExecuteScalarFunctionAsync<Guid>("sp_application_create", cancellationToken,
            DbParam.Text("p_name", name, 200),
            DbParam.Text("p_url", url, 500),
            DbParam.Text("p_client_id", clientId, 100),
            DbParam.Text("p_client_secret_hash", clientSecretHash, 500),
            DbParam.Text("p_webhook_url", webhookUrl, 500),
            DbParam.Boolean("p_allow_user_api", allowUserApi),
            DbParam.TextArray("p_redirect_uris", redirectUris, 500));

    public Task<ApplicationEntity?> GetByGuidAsync(Guid applicationGuid, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_application_get_by_guid", MapApplicationWithRedirectUris, cancellationToken,
            DbParam.Uuid("p_application_guid", applicationGuid));

    public Task<ApplicationEntity?> GetByClientIdAsync(string clientId, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_application_get_by_client_id", MapApplicationWithRedirectUris, cancellationToken,
            DbParam.Text("p_client_id", clientId, 100));

    public Task UpdateAsync(
        Guid applicationGuid,
        string name,
        string url,
        string? webhookUrl,
        bool isActive,
        bool allowUserApi,
        CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_application_update", cancellationToken,
            DbParam.Uuid("p_application_guid", applicationGuid),
            DbParam.Text("p_name", name, 200),
            DbParam.Text("p_url", url, 500),
            DbParam.Text("p_webhook_url", webhookUrl, 500),
            DbParam.Boolean("p_is_active", isActive),
            DbParam.Boolean("p_allow_user_api", allowUserApi));

    public Task RegenerateSecretAsync(Guid applicationGuid, string newClientSecretHash, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_application_regenerate_secret", cancellationToken,
            DbParam.Uuid("p_application_guid", applicationGuid),
            DbParam.Text("p_new_client_secret_hash", newClientSecretHash, 500));

    public Task<ApplicationSecretEntity?> GetSecretByClientIdAsync(string clientId, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_application_get_secret_hash_by_client_id",
            reader => new ApplicationSecretEntity
            {
                ApplicationGuid = reader.Get<Guid>("application_guid"),
                ClientId = reader.Get<string>("client_id"),
                ClientSecretHash = reader.Get<string>("client_secret_hash"),
                IsActive = reader.Get<bool>("is_active"),
                AllowUserApi = reader.Get<bool>("allow_user_api")
            },
            cancellationToken,
            DbParam.Text("p_client_id", clientId, 100));

    public Task<IReadOnlyList<ApplicationEntity>> SearchAsync(
        string? nameFilter,
        bool? isActive,
        int pageNumber,
        int pageSize,
        CancellationToken cancellationToken) =>
        connectionFactory.QueryFunctionAsync("sp_application_search", MapApplication, cancellationToken,
            DbParam.Text("p_name_filter", nameFilter, 200),
            DbParam.Boolean("p_is_active", isActive),
            DbParam.Integer("p_page_number", pageNumber),
            DbParam.Integer("p_page_size", pageSize));

    public Task DeleteAsync(Guid applicationGuid, CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_application_delete", cancellationToken,
            DbParam.Uuid("p_application_guid", applicationGuid));

    private static ApplicationEntity MapApplicationWithRedirectUris(NpgsqlDataReader reader)
    {
        var application = MapApplication(reader);
        foreach (var redirectUri in reader.Get<string[]>("redirect_uris"))
        {
            application.RedirectUris.Add(redirectUri);
        }

        return application;
    }

    private static ApplicationEntity MapApplication(NpgsqlDataReader reader) => new()
    {
        ApplicationId = reader.Get<int>("application_id"),
        ApplicationGuid = reader.Get<Guid>("application_guid"),
        Name = reader.Get<string>("name"),
        Url = reader.Get<string>("url"),
        ClientId = reader.Get<string>("client_id"),
        WebhookUrl = reader.Get<string?>("webhook_url"),
        IsActive = reader.Get<bool>("is_active"),
        AllowUserApi = reader.Get<bool>("allow_user_api"),
        CreatedAtUtc = reader.Get<DateTime>("created_at_utc"),
        ModifiedAtUtc = reader.Get<DateTime?>("modified_at_utc")
    };
}
