using AuthSPE.Api.Data.Repositories;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Auth;

/// <summary>
/// Opens and closes AuthSPE's SSO session: a random token in the HttpOnly session cookie, whose
/// hash is stored in the sessions table. Read back on each request by <see cref="SessionAuthenticationHandler"/>.
/// </summary>
public sealed class SessionManager(ISessionRepository sessions, IOptions<SessionOptions> options, TimeProvider timeProvider)
{
    private readonly SessionOptions _options = options.Value;

    /// <summary>
    /// Starts a new session for <paramref name="userGuid"/>. A persistent session ("Rester connecté")
    /// gets a cookie that survives the browser closing; a normal one gets a browser-session cookie.
    /// </summary>
    public async Task SignInAsync(HttpContext httpContext, Guid userGuid, bool persistent, CancellationToken cancellationToken)
    {
        // The previous session in this browser, if any, is closed: one cookie, one live session.
        await RevokeCurrentAsync(httpContext, cancellationToken);

        var (idleMinutes, maxLifetimeMinutes) = persistent
            ? (_options.PersistentLifetimeDays * 24 * 60, _options.PersistentLifetimeDays * 24 * 60)
            : (_options.IdleTimeoutMinutes, _options.MaxLifetimeHours * 60);

        var token = OpaqueToken.Generate();
        await sessions.CreateAsync(
            OpaqueToken.Hash(token),
            userGuid,
            persistent,
            idleMinutes,
            maxLifetimeMinutes,
            httpContext.Request.Headers.UserAgent.ToString(),
            httpContext.Connection.RemoteIpAddress?.ToString(),
            cancellationToken);

        var expiresAt = persistent ? timeProvider.GetUtcNow().AddMinutes(maxLifetimeMinutes) : (DateTimeOffset?)null;
        httpContext.Response.Cookies.Append(AuthConstants.SessionCookieName, token, CookieOptions(expiresAt));
    }

    /// <summary>Revokes the current session in the database and deletes the cookie.</summary>
    public async Task SignOutAsync(HttpContext httpContext, CancellationToken cancellationToken)
    {
        await RevokeCurrentAsync(httpContext, cancellationToken);
        httpContext.Response.Cookies.Delete(AuthConstants.SessionCookieName, CookieOptions(expiresAt: null));
    }

    private async Task RevokeCurrentAsync(HttpContext httpContext, CancellationToken cancellationToken)
    {
        var token = httpContext.Request.Cookies[AuthConstants.SessionCookieName];
        if (!string.IsNullOrEmpty(token))
        {
            await sessions.RevokeAsync(OpaqueToken.Hash(token), cancellationToken);
        }
    }

    // Lax (not Strict) so that the cookie is sent when a client application redirects the browser
    // to /oauth/authorize or /oauth/logout; cross-site POSTs (CSRF) still never carry it.
    private static CookieOptions CookieOptions(DateTimeOffset? expiresAt) => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Lax,
        Path = "/",
        IsEssential = true,
        Expires = expiresAt
    };
}
