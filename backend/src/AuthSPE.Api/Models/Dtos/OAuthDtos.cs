using System.ComponentModel;
using System.Text.Json.Serialization;

namespace AuthSPE.Api.Models.Dtos;

// OAuth and discovery answers. Field names are fixed by the RFCs (snake_case), hence the explicit
// JsonPropertyName: the API's camelCase policy must not apply to them.

/// <summary>Successful token response (RFC 6749 §5.1).</summary>
public sealed record OAuthTokenResponse(
    [property: JsonPropertyName("access_token"), Description("Jeton d'accès : JWT RS256 signé par AuthSPE, à vérifier avec /.well-known/jwks.json.")]
    string AccessToken,
    [property: JsonPropertyName("token_type"), Description("Toujours `Bearer`.")]
    string TokenType,
    [property: JsonPropertyName("expires_in"), Description("Durée de validité du jeton, en secondes.")]
    int ExpiresIn);

/// <summary>Token endpoint error (RFC 6749 §5.2).</summary>
public sealed record OAuthErrorResponse(
    [property: JsonPropertyName("error"), Description("`invalid_request`, `invalid_client`, `invalid_grant`, `unauthorized_client` ou `unsupported_grant_type`.")]
    string Error,
    [property: JsonPropertyName("error_description"), Description("Explication en anglais, pour le développeur.")]
    string ErrorDescription);

/// <summary>Profile of the user a user access token was issued for.</summary>
public sealed record UserInfoResponse(
    [property: JsonPropertyName("sub"), Description("GUID de l'utilisateur, identifiant stable à conserver côté application.")]
    Guid Sub,
    [property: JsonPropertyName("preferred_username"), Description("Login de connexion. Il peut changer : ne pas s'en servir pour reconnaître l'utilisateur.")]
    string PreferredUserName,
    [property: JsonPropertyName("email"), Description("Adresse de contact, que plusieurs utilisateurs peuvent partager : ne pas s'en servir pour reconnaître l'utilisateur.")]
    string Email,
    [property: JsonPropertyName("given_name"), Description("Prénom.")]
    string GivenName,
    [property: JsonPropertyName("family_name"), Description("Nom.")]
    string FamilyName,
    [property: JsonPropertyName("licence"), Description("Numéro de licence, null s'il n'est pas renseigné.")]
    string? Licence);

/// <summary>JWK Set (RFC 7517).</summary>
public sealed record JsonWebKeySetResponse(
    [property: JsonPropertyName("keys")]
    IReadOnlyList<JsonWebKeyResponse> Keys);

/// <summary>Public RSA key (RFC 7517 / RFC 7518).</summary>
public sealed record JsonWebKeyResponse(
    [property: JsonPropertyName("kty"), Description("`RSA`.")]
    string Kty,
    [property: JsonPropertyName("use"), Description("`sig` : clé de signature.")]
    string Use,
    [property: JsonPropertyName("alg"), Description("`RS256`.")]
    string Alg,
    [property: JsonPropertyName("kid"), Description("Identifiant de la clé (empreinte RFC 7638), repris dans l'en-tête `kid` des jetons.")]
    string Kid,
    [property: JsonPropertyName("n"), Description("Module RSA, en base64url.")]
    string N,
    [property: JsonPropertyName("e"), Description("Exposant RSA, en base64url.")]
    string E);

/// <summary>Authorization server metadata (RFC 8414).</summary>
public sealed record AuthorizationServerMetadataResponse(
    [property: JsonPropertyName("issuer"), Description("Valeur du claim `iss` des jetons.")]
    string Issuer,
    [property: JsonPropertyName("authorization_endpoint")]
    string AuthorizationEndpoint,
    [property: JsonPropertyName("token_endpoint")]
    string TokenEndpoint,
    [property: JsonPropertyName("userinfo_endpoint")]
    string UserInfoEndpoint,
    [property: JsonPropertyName("end_session_endpoint")]
    string EndSessionEndpoint,
    [property: JsonPropertyName("jwks_uri")]
    string JwksUri,
    [property: JsonPropertyName("response_types_supported")]
    IReadOnlyList<string> ResponseTypesSupported,
    [property: JsonPropertyName("grant_types_supported")]
    IReadOnlyList<string> GrantTypesSupported,
    [property: JsonPropertyName("code_challenge_methods_supported")]
    IReadOnlyList<string> CodeChallengeMethodsSupported,
    [property: JsonPropertyName("token_endpoint_auth_methods_supported")]
    IReadOnlyList<string> TokenEndpointAuthMethodsSupported);
