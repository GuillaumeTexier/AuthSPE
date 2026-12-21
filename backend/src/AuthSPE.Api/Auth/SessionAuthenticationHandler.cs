using System.Security.Claims;
using System.Text.Encodings.Web;
using AuthSPE.Api.Data.Repositories;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Auth;

/// <summary>
/// "Session" scheme: authenticates AuthSPE's own SSO session from the HttpOnly session cookie.
/// The session and its user are re-read from the database on every request, so logout,
/// deactivation and admin removal apply at once. Challenge answers 401, Forbid 403.
/// </summary>
public sealed class SessionAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    ISessionRepository sessions,
    IOptions<SessionOptions> sessionOptions)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var token = Request.Cookies[AuthConstants.SessionCookieName];
        if (string.IsNullOrEmpty(token))
        {
            return AuthenticateResult.NoResult();
        }

        var user = await sessions.ValidateAsync(
            OpaqueToken.Hash(token), sessionOptions.Value.IdleTimeoutMinutes, Context.RequestAborted);
        if (user is null)
        {
            return AuthenticateResult.Fail("Unknown, expired or revoked session, or inactive user.");
        }

        var identity = new ClaimsIdentity(
            [
                new Claim(AuthConstants.Claims.Subject, user.UserGuid.ToString()),
                new Claim(AuthConstants.Claims.TokenUse, AuthConstants.TokenUses.Session),
                new Claim(AuthConstants.Claims.IsAdmin, user.IsAdmin ? "true" : "false")
            ],
            Scheme.Name,
            AuthConstants.Claims.Subject,
            roleType: null);

        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }
}
