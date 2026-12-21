using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Auth;

/// <summary>
/// Guards /oauth/logout against open redirects: the post_logout_redirect_uri must be, character for
/// character, the application's URL or one of its declared redirect URIs.
/// </summary>
public static class PostLogoutRedirectValidator
{
    public static bool IsAllowed(ApplicationEntity application, string? postLogoutRedirectUri)
    {
        if (string.IsNullOrEmpty(postLogoutRedirectUri) || !application.IsActive)
        {
            return false;
        }

        return string.Equals(application.Url, postLogoutRedirectUri, StringComparison.Ordinal)
            || application.RedirectUris.Contains(postLogoutRedirectUri, StringComparer.Ordinal);
    }
}
