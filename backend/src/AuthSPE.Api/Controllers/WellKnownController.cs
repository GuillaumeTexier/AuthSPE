using AuthSPE.Api.Auth;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AuthSPE.Api.Controllers;

/// <summary>Discovery documents for client applications: public signing key and server metadata.</summary>
[Route(".well-known")]
public sealed class WellKnownController(SigningKeyProvider signingKeys, IOptions<JwtOptions> jwtOptions) : ControllerBase
{
    /// <summary>JWKS (RFC 7517): the public key that verifies every token signed by AuthSPE.</summary>
    [HttpGet("jwks.json")]
    public IActionResult Jwks() => Ok(new
    {
        keys = new[]
        {
            new
            {
                kty = "RSA",
                use = "sig",
                alg = SigningKeyProvider.Algorithm,
                kid = signingKeys.KeyId,
                n = Base64UrlEncoder.Encode(signingKeys.Modulus),
                e = Base64UrlEncoder.Encode(signingKeys.Exponent)
            }
        }
    });

    /// <summary>Authorization server metadata (RFC 8414).</summary>
    [HttpGet("oauth-authorization-server")]
    public IActionResult Metadata()
    {
        var issuer = jwtOptions.Value.Issuer.TrimEnd('/');
        return Ok(new
        {
            issuer = jwtOptions.Value.Issuer,
            authorization_endpoint = $"{issuer}/oauth/authorize",
            token_endpoint = $"{issuer}/oauth/token",
            userinfo_endpoint = $"{issuer}/oauth/userinfo",
            end_session_endpoint = $"{issuer}/oauth/logout",
            jwks_uri = $"{issuer}/.well-known/jwks.json",
            response_types_supported = new[] { "code" },
            grant_types_supported = new[] { "authorization_code", "client_credentials" },
            code_challenge_methods_supported = new[] { Pkce.S256 },
            token_endpoint_auth_methods_supported = new[] { "client_secret_basic", "client_secret_post" }
        });
    }
}
