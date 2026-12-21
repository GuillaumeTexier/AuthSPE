using AuthSPE.Api.Auth;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.OpenApi;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace AuthSPE.Api.Controllers;

/// <summary>Discovery documents for client applications: public signing key and server metadata.</summary>
[Tags(ApiTags.Discovery)]
[ApiExplorerSettings(IgnoreApi = false)] // Listed in the API reference without [ApiController].
[Route(".well-known")]
public sealed class WellKnownController(SigningKeyProvider signingKeys, IOptions<JwtOptions> jwtOptions) : ControllerBase
{
    /// <summary>JWKS (RFC 7517): the public key that verifies every token signed by AuthSPE.</summary>
    [EndpointSummary("Clé publique de signature (JWKS)")]
    [EndpointDescription("Vérifie la signature RS256 de tous les jetons et webhooks d'AuthSPE. Choisir la clé dont le `kid` est celui de l'en-tête du jeton.")]
    [HttpGet("jwks.json")]
    public ActionResult<JsonWebKeySetResponse> Jwks() => Ok(new JsonWebKeySetResponse(
    [
        new JsonWebKeyResponse(
            Kty: "RSA",
            Use: "sig",
            Alg: SigningKeyProvider.Algorithm,
            Kid: signingKeys.KeyId,
            N: Base64UrlEncoder.Encode(signingKeys.Modulus),
            E: Base64UrlEncoder.Encode(signingKeys.Exponent))
    ]));

    /// <summary>Authorization server metadata (RFC 8414).</summary>
    [EndpointSummary("Métadonnées du serveur d'autorisation (RFC 8414)")]
    [EndpointDescription("Adresses des points d'entrée et capacités, pour les bibliothèques OAuth qui se configurent seules.")]
    [HttpGet("oauth-authorization-server")]
    public ActionResult<AuthorizationServerMetadataResponse> Metadata()
    {
        var issuer = jwtOptions.Value.Issuer.TrimEnd('/');
        return Ok(new AuthorizationServerMetadataResponse(
            Issuer: jwtOptions.Value.Issuer,
            AuthorizationEndpoint: $"{issuer}/oauth/authorize",
            TokenEndpoint: $"{issuer}/oauth/token",
            UserInfoEndpoint: $"{issuer}/oauth/userinfo",
            EndSessionEndpoint: $"{issuer}/oauth/logout",
            JwksUri: $"{issuer}/.well-known/jwks.json",
            ResponseTypesSupported: ["code"],
            GrantTypesSupported: ["authorization_code", "client_credentials"],
            CodeChallengeMethodsSupported: [Pkce.S256],
            TokenEndpointAuthMethodsSupported: ["client_secret_basic", "client_secret_post"]));
    }
}
