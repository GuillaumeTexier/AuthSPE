using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthSPE.Api.Auth;

/// <summary>Identity of the user put into an access token issued to a client application.</summary>
public sealed record UserTokenSubject(
    Guid UserGuid,
    string Login,
    string Email,
    string FirstName,
    string LastName,
    string? LicenceNumber);

public sealed record IssuedToken(string Token, DateTimeOffset ExpiresAt, int ExpiresInSeconds);

/// <summary>Issues every JWT signed by AuthSPE (RS256) and builds the matching validation parameters.</summary>
public sealed class TokenService(SigningKeyProvider signingKeys, IOptions<JwtOptions> options, TimeProvider timeProvider)
{
    private static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(30);

    private readonly JsonWebTokenHandler _handler = new();
    private readonly JwtOptions _options = options.Value;

    /// <summary>Access token issued to <paramref name="clientId"/> on behalf of a user (authorization_code grant).</summary>
    public IssuedToken CreateUserAccessToken(UserTokenSubject user, string clientId)
    {
        var claims = new Dictionary<string, object>
        {
            [AuthConstants.Claims.Subject] = user.UserGuid.ToString(),
            [AuthConstants.Claims.TokenUse] = AuthConstants.TokenUses.User,
            [AuthConstants.Claims.ClientId] = clientId,
            [AuthConstants.Claims.PreferredUserName] = user.Login,
            [AuthConstants.Claims.Email] = user.Email,
            [AuthConstants.Claims.GivenName] = user.FirstName,
            [AuthConstants.Claims.FamilyName] = user.LastName
        };

        if (!string.IsNullOrEmpty(user.LicenceNumber))
        {
            claims[AuthConstants.Claims.Licence] = user.LicenceNumber;
        }

        return Create(clientId, TimeSpan.FromMinutes(_options.AccessTokenLifetimeMinutes), claims);
    }

    /// <summary>Access token for the user REST API, issued to an application itself (client_credentials grant).</summary>
    public IssuedToken CreateClientAccessToken(string clientId) =>
        Create(
            AuthConstants.ApiAudience,
            TimeSpan.FromMinutes(_options.AccessTokenLifetimeMinutes),
            new Dictionary<string, object>
            {
                [AuthConstants.Claims.Subject] = clientId,
                [AuthConstants.Claims.TokenUse] = AuthConstants.TokenUses.Client,
                [AuthConstants.Claims.ClientId] = clientId
            });

    /// <summary>
    /// Validation parameters for tokens signed by AuthSPE. A null <paramref name="audience"/> skips the
    /// audience check (user access tokens carry the client_id as audience); callers then rely on token_use.
    /// </summary>
    public static TokenValidationParameters CreateValidationParameters(SigningKeyProvider signingKeys, string issuer, string? audience) => new()
    {
        ValidIssuer = issuer,
        ValidateIssuer = true,
        ValidAudience = audience,
        ValidateAudience = audience is not null,
        IssuerSigningKey = signingKeys.PublicKey,
        ValidateIssuerSigningKey = true,
        ValidAlgorithms = [SigningKeyProvider.Algorithm],
        ValidateLifetime = true,
        RequireExpirationTime = true,
        ClockSkew = ClockSkew
    };

    /// <summary>Lifetime of a webhook notification: it is signed again at each attempt.</summary>
    public static readonly TimeSpan SecurityEventTokenLifetime = TimeSpan.FromHours(1);

    public const string SecurityEventTokenType = "secevent+jwt";

    /// <summary>
    /// Webhook notification as a Security Event Token (RFC 8417): JWT of type "secevent+jwt", signed
    /// with the same key as every AuthSPE token (the application checks it with /oauth/jwks), for
    /// the application only (aud = client_id). jti identifies the event: the same value on every
    /// retry, so the application can ignore a duplicate. Minimal content: the user GUID only.
    /// </summary>
    public string CreateSecurityEventToken(string clientId, Guid eventGuid, string eventUri, Guid? userGuid)
    {
        var now = timeProvider.GetUtcNow();
        var eventPayload = new Dictionary<string, object>();
        if (userGuid is { } guid)
        {
            eventPayload["user_guid"] = guid.ToString();
        }

        return _handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = _options.Issuer,
            Audience = clientId,
            TokenType = SecurityEventTokenType,
            Claims = new Dictionary<string, object>
            {
                [JwtRegisteredClaimNames.Jti] = eventGuid.ToString(),
                [AuthConstants.Claims.TokenUse] = AuthConstants.TokenUses.Webhook,
                ["events"] = new Dictionary<string, object> { [eventUri] = eventPayload }
            },
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = now.Add(SecurityEventTokenLifetime).UtcDateTime,
            SigningCredentials = signingKeys.SigningCredentials
        });
    }

    private IssuedToken Create(string audience, TimeSpan lifetime, Dictionary<string, object> claims)
    {
        var now = timeProvider.GetUtcNow();
        var expiresAt = now.Add(lifetime);

        claims[JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString("N");

        var token = _handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = _options.Issuer,
            Audience = audience,
            Claims = claims,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expiresAt.UtcDateTime,
            SigningCredentials = signingKeys.SigningCredentials
        });

        return new IssuedToken(token, expiresAt, (int)lifetime.TotalSeconds);
    }
}
