namespace AuthSPE.Api.Auth.Mfa;

/// <summary>
/// Pending login between the password and the second factor: an opaque token in a short-lived
/// HttpOnly cookie, whose hash is stored in the mfa_challenges table. It grants nothing by itself.
/// Strict: only ever sent by AuthSPE's own login page (same-site fetch).
/// </summary>
public static class MfaLoginCookie
{
    public const string Name = "__Host-authspe_mfa";

    public static void Append(HttpResponse response, string token, TimeSpan lifetime) =>
        response.Cookies.Append(Name, token, Options(DateTimeOffset.UtcNow.Add(lifetime)));

    public static string? Read(HttpRequest request) => request.Cookies[Name];

    public static void Delete(HttpResponse response) => response.Cookies.Delete(Name, Options(expiresAt: null));

    private static CookieOptions Options(DateTimeOffset? expiresAt) => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Strict,
        Path = "/",
        IsEssential = true,
        Expires = expiresAt
    };
}
