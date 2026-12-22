using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Data.Repositories;

public sealed class AuthorizationCodeRepository(IDbConnectionFactory connectionFactory) : IAuthorizationCodeRepository
{
    public Task CreateAsync(
        string codeHash,
        string clientId,
        Guid userGuid,
        string redirectUri,
        string codeChallenge,
        int lifetimeSeconds,
        CancellationToken cancellationToken) =>
        connectionFactory.ExecuteFunctionAsync("sp_authorization_code_create", cancellationToken,
            DbParam.Text("p_code_hash", codeHash, 64),
            DbParam.Text("p_client_id", clientId, 100),
            DbParam.Uuid("p_user_guid", userGuid),
            DbParam.Text("p_redirect_uri", redirectUri, 500),
            DbParam.Text("p_code_challenge", codeChallenge, 128),
            DbParam.Integer("p_lifetime_seconds", lifetimeSeconds));

    public Task<AuthorizationCodeEntity?> ConsumeAsync(string codeHash, CancellationToken cancellationToken) =>
        connectionFactory.QueryFirstFunctionAsync("sp_authorization_code_consume",
            reader => new AuthorizationCodeEntity
            {
                ClientId = reader.Get<string>("client_id"),
                UserGuid = reader.Get<Guid>("user_guid"),
                RedirectUri = reader.Get<string>("redirect_uri"),
                CodeChallenge = reader.Get<string>("code_challenge")
            },
            cancellationToken,
            DbParam.Text("p_code_hash", codeHash, 64));
}
