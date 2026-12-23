using System.ComponentModel;
using System.Text;
using AuthSPE.Api.Auth;
using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.OpenApi;
using AuthSPE.Api.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Controllers;

/// <summary>
/// OAuth 2.0 authorization server (RFC 6749): Authorization Code grant with mandatory PKCE S256
/// (RFC 7636) for user sign-in, and client_credentials for applications calling the user API.
/// No [ApiController]: errors must follow the OAuth formats, not ProblemDetails.
/// </summary>
[Tags(ApiTags.OAuth)]
[ApiExplorerSettings(IgnoreApi = false)] // Listed in the API reference without [ApiController].
[Route("oauth")]
public sealed class OAuthController(
    IApplicationRepository applicationRepository,
    IAuthorizationCodeRepository authorizationCodeRepository,
    IUserRepository userRepository,
    IPasswordHasher passwordHasher,
    TokenService tokenService,
    SessionManager sessionManager,
    IOptions<JwtOptions> jwtOptions) : ControllerBase
{
    private const string LoginPagePath = "/pages/login.html";

    [EndpointSummary("Connecter un utilisateur (Authorization Code + PKCE)")]
    [EndpointDescription("À ouvrir dans le navigateur de l'utilisateur, pas à appeler en direct. Si l'utilisateur n'a pas de session, il passe par la page de connexion d'AuthSPE (et son second facteur), puis revient ici. AuthSPE redirige ensuite vers `redirect_uri` avec `code` et `state`, ou avec `error` (`unsupported_response_type`, `invalid_request`).\n\nTant que `client_id` et `redirect_uri` ne sont pas reconnus, l'erreur est affichée à l'utilisateur (texte brut, code 400) et rien n'est redirigé.")]
    [ProducesResponseType(StatusCodes.Status302Found)]
    [ProducesResponseType<string>(StatusCodes.Status400BadRequest, "text/plain")]
    [HttpGet("authorize")]
    public async Task<IActionResult> Authorize(
        [FromQuery(Name = "response_type"), Description("Toujours `code`.")] string? responseType,
        [FromQuery(Name = "client_id"), Description("client_id de l'application.")] string? clientId,
        [FromQuery(Name = "redirect_uri"), Description("Adresse de retour, identique à l'une de celles déclarées pour l'application.")] string? redirectUri,
        [FromQuery(Name = "state"), Description("Valeur aléatoire renvoyée telle quelle sur redirect_uri, à comparer contre le CSRF.")] string? state,
        [FromQuery(Name = "code_challenge"), Description("SHA-256 du code_verifier, encodé en base64url sans remplissage (43 caractères).")] string? codeChallenge,
        [FromQuery(Name = "code_challenge_method"), Description("Toujours `S256`.")] string? codeChallengeMethod,
        CancellationToken cancellationToken)
    {
        // RFC 6749 §4.1.2.1: as long as the client and its redirect_uri are not trusted, the error is
        // shown to the user and never redirected (no open redirect).
        if (string.IsNullOrEmpty(clientId))
        {
            return AuthorizeErrorPage("Paramètre client_id manquant.");
        }

        var application = await applicationRepository.GetByClientIdAsync(clientId, cancellationToken);
        if (application is null || !application.IsActive)
        {
            return AuthorizeErrorPage("Application inconnue ou désactivée.");
        }

        if (string.IsNullOrEmpty(redirectUri) || !application.RedirectUris.Contains(redirectUri, StringComparer.Ordinal))
        {
            return AuthorizeErrorPage("Adresse de retour (redirect_uri) absente ou non déclarée pour cette application.");
        }

        // From here on, errors go back to the (trusted) client.
        if (responseType != "code")
        {
            return RedirectToClient(redirectUri, state, ("error", "unsupported_response_type"));
        }

        if (!Pkce.IsSupportedMethod(codeChallengeMethod) || !Pkce.IsValidChallenge(codeChallenge))
        {
            return RedirectToClient(redirectUri, state,
                ("error", "invalid_request"),
                ("error_description", "PKCE is required: code_challenge with code_challenge_method=S256."));
        }

        var session = await HttpContext.AuthenticateAsync(AuthConstants.SessionScheme);
        if (!session.Succeeded
            || !Guid.TryParse(session.Principal.FindFirst(AuthConstants.Claims.Subject)?.Value, out var userGuid))
        {
            var returnUrl = Request.Path + Request.QueryString;
            return Redirect($"{LoginPagePath}?returnUrl={Uri.EscapeDataString(returnUrl)}");
        }

        var code = OpaqueToken.Generate();
        await authorizationCodeRepository.CreateAsync(
            OpaqueToken.Hash(code),
            application.ClientId,
            userGuid,
            redirectUri,
            codeChallenge!,
            jwtOptions.Value.AuthorizationCodeLifetimeSeconds,
            cancellationToken);

        return RedirectToClient(redirectUri, state, ("code", code));
    }

    [EndpointSummary("Obtenir un jeton d'accès")]
    [EndpointDescription("`authorization_code` : échange le code reçu sur `redirect_uri` contre un jeton utilisateur (`aud` = `client_id`, claims `sub`, `preferred_username`, `email`, `given_name`, `family_name`, `licence`). Le code est à usage unique et valable 60 s ; présenté avec un mauvais client, une mauvaise `redirect_uri` ou un mauvais `code_verifier`, il est perdu.\n\n`client_credentials` : jeton d'application (`aud` = `authspe-api`) pour l'API utilisateurs.\n\nPas de refresh token : en demander un nouveau à l'expiration.")]
    [ProducesResponseType<OAuthTokenResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType<OAuthErrorResponse>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<OAuthErrorResponse>(StatusCodes.Status401Unauthorized)]
    [HttpPost("token")]
    [Consumes("application/x-www-form-urlencoded")]
    [EnableRateLimiting(AuthConstants.AuthRateLimitPolicy)]
    public async Task<IActionResult> Token(CancellationToken cancellationToken)
    {
        // RFC 6749 §5.1: token responses must never be cached.
        Response.Headers.CacheControl = "no-store";
        Response.Headers.Pragma = "no-cache";

        var form = await Request.ReadFormAsync(cancellationToken);

        var (clientId, clientSecret, usedBasicAuth) = ReadClientCredentials(form);
        if (clientId is null || clientSecret is null)
        {
            return TokenError("invalid_client", "Client authentication is required.", StatusCodes.Status401Unauthorized, usedBasicAuth);
        }

        // Unknown or inactive client: a dummy hash is still checked (same response time).
        var found = await applicationRepository.GetSecretByClientIdAsync(clientId, cancellationToken);
        var client = found is { IsActive: true } ? found : null;
        if (!await passwordHasher.VerifyAsync(client?.ClientSecretHash, clientSecret, cancellationToken) || client is null)
        {
            return TokenError("invalid_client", "Client authentication failed.", StatusCodes.Status401Unauthorized, usedBasicAuth);
        }

        return form["grant_type"].ToString() switch
        {
            "authorization_code" => await ExchangeAuthorizationCodeAsync(form, client.ClientId, cancellationToken),
            "client_credentials" => client.AllowUserApi
                ? TokenResponse(tokenService.CreateClientAccessToken(client.ClientId))
                : TokenError("unauthorized_client", "This application is not allowed to use the user API."),
            "" => TokenError("invalid_request", "grant_type is required."),
            _ => TokenError("unsupported_grant_type", "Supported grant types: authorization_code, client_credentials.")
        };
    }

    /// <summary>
    /// Application-initiated logout (in the manner of OpenID Connect RP-Initiated Logout): closes the
    /// SSO session, then sends the user back to the application when post_logout_redirect_uri is
    /// declared for it, or to the login page otherwise. GET, so that an application can simply
    /// redirect the browser here; a third-party link can at worst sign the user out.
    /// </summary>
    [EndpointSummary("Déconnecter l'utilisateur")]
    [EndpointDescription("À ouvrir dans le navigateur. Ferme la session SSO d'AuthSPE, puis renvoie vers `post_logout_redirect_uri` si elle correspond à l'URL de l'application ou à l'une de ses adresses de retour, sinon vers la page de connexion. Les autres applications où l'utilisateur est connecté gardent leur propre session.")]
    [ProducesResponseType(StatusCodes.Status302Found)]
    [HttpGet("logout")]
    public async Task<IActionResult> Logout(
        [FromQuery(Name = "client_id"), Description("client_id de l'application, nécessaire pour revenir vers elle.")] string? clientId,
        [FromQuery(Name = "post_logout_redirect_uri"), Description("Où renvoyer l'utilisateur : l'URL de l'application ou l'une de ses adresses de retour.")] string? postLogoutRedirectUri,
        [FromQuery(Name = "state"), Description("Valeur renvoyée telle quelle avec la redirection.")] string? state,
        CancellationToken cancellationToken)
    {
        await sessionManager.SignOutAsync(HttpContext, cancellationToken);

        if (!string.IsNullOrEmpty(clientId) && !string.IsNullOrEmpty(postLogoutRedirectUri))
        {
            var application = await applicationRepository.GetByClientIdAsync(clientId, cancellationToken);
            if (application is not null && PostLogoutRedirectValidator.IsAllowed(application, postLogoutRedirectUri))
            {
                return RedirectToClient(postLogoutRedirectUri, state);
            }
        }

        return Redirect($"{LoginPagePath}?loggedOut=1");
    }

    [EndpointSummary("Profil de l'utilisateur")]
    [EndpointDescription("Avec le jeton utilisateur obtenu par `authorization_code`. Les mêmes informations figurent dans les claims du jeton.")]
    [ProducesResponseType<UserInfoResponse>(StatusCodes.Status200OK)]
    [HttpGet("userinfo")]
    [Authorize(Policy = AuthConstants.UserInfoPolicy)]
    public async Task<IActionResult> UserInfo(CancellationToken cancellationToken)
    {
        if (!Guid.TryParse(User.FindFirst(AuthConstants.Claims.Subject)?.Value, out var userGuid))
        {
            return Unauthorized();
        }

        var user = await userRepository.GetByGuidAsync(userGuid, cancellationToken);
        if (user is null || !user.IsActive)
        {
            return Unauthorized();
        }

        return Ok(new UserInfoResponse(user.UserGuid, user.Login, user.Email, user.FirstName, user.LastName, user.LicenceNumber));
    }

    private async Task<IActionResult> ExchangeAuthorizationCodeAsync(IFormCollection form, string clientId, CancellationToken cancellationToken)
    {
        var code = form["code"].ToString();
        var redirectUri = form["redirect_uri"].ToString();
        var codeVerifier = form["code_verifier"].ToString();

        if (code.Length == 0 || redirectUri.Length == 0 || codeVerifier.Length == 0)
        {
            return TokenError("invalid_request", "code, redirect_uri and code_verifier are required.");
        }

        // Consumed first, whatever happens next: a code presented with a wrong client, redirect_uri
        // or verifier is burned, so it cannot be retried.
        var authorizationCode = await authorizationCodeRepository.ConsumeAsync(OpaqueToken.Hash(code), cancellationToken);
        if (authorizationCode is null
            || !string.Equals(authorizationCode.ClientId, clientId, StringComparison.Ordinal)
            || !string.Equals(authorizationCode.RedirectUri, redirectUri, StringComparison.Ordinal)
            || !Pkce.Verify(codeVerifier, authorizationCode.CodeChallenge))
        {
            return TokenError("invalid_grant", "Invalid, expired or already used authorization code.");
        }

        var user = await userRepository.GetByGuidAsync(authorizationCode.UserGuid, cancellationToken);
        if (user is null || !user.IsActive)
        {
            return TokenError("invalid_grant", "The user account is no longer active.");
        }

        var subject = new UserTokenSubject(user.UserGuid, user.Login, user.Email, user.FirstName, user.LastName, user.LicenceNumber);
        return TokenResponse(tokenService.CreateUserAccessToken(subject, clientId));
    }

    /// <summary>client_secret_basic (Authorization header, preferred) or client_secret_post (form fields).</summary>
    private (string? ClientId, string? ClientSecret, bool UsedBasicAuth) ReadClientCredentials(IFormCollection form)
    {
        var header = Request.Headers.Authorization.ToString();
        if (header.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(header["Basic ".Length..].Trim()));
                var separator = decoded.IndexOf(':');
                if (separator > 0)
                {
                    // RFC 6749 §2.3.1: both parts are form-urlencoded before being base64-encoded.
                    return (Uri.UnescapeDataString(decoded[..separator].Replace('+', ' ')),
                            Uri.UnescapeDataString(decoded[(separator + 1)..].Replace('+', ' ')),
                            true);
                }
            }
            catch (FormatException)
            {
                // Falls through to "no credentials".
            }

            return (null, null, true);
        }

        var clientId = form["client_id"].ToString();
        var clientSecret = form["client_secret"].ToString();
        return (clientId.Length > 0 ? clientId : null, clientSecret.Length > 0 ? clientSecret : null, false);
    }

    private RedirectResult RedirectToClient(string redirectUri, string? state, params (string Key, string Value)[] parameters)
    {
        var query = parameters.ToDictionary(p => p.Key, p => (string?)p.Value);
        if (!string.IsNullOrEmpty(state))
        {
            query["state"] = state;
        }

        return Redirect(QueryHelpers.AddQueryString(redirectUri, query));
    }

    private ContentResult AuthorizeErrorPage(string message) => new()
    {
        StatusCode = StatusCodes.Status400BadRequest,
        ContentType = "text/plain; charset=utf-8",
        Content = $"Connexion impossible : {message}\nContactez l'administrateur de l'application qui vous a redirigé ici."
    };

    private OkObjectResult TokenResponse(IssuedToken token) =>
        Ok(new OAuthTokenResponse(token.Token, "Bearer", token.ExpiresInSeconds));

    private ObjectResult TokenError(string error, string description, int statusCode = StatusCodes.Status400BadRequest, bool usedBasicAuth = false)
    {
        if (statusCode == StatusCodes.Status401Unauthorized && usedBasicAuth)
        {
            Response.Headers.WWWAuthenticate = "Basic realm=\"AuthSPE\"";
        }

        return StatusCode(statusCode, new OAuthErrorResponse(error, description));
    }
}
