namespace AuthSPE.Api.Auth;

/// <summary>
/// Guards the post-login redirection against open redirects: only paths local to AuthSPE are
/// accepted ("/oauth/authorize?...", "/pages/users.html"), never an absolute or protocol-relative URL.
/// </summary>
public static class ReturnUrlValidator
{
    public static bool IsLocal(string? url)
    {
        if (string.IsNullOrEmpty(url) || url[0] != '/')
        {
            return false;
        }

        if (url.Length == 1)
        {
            return true;
        }

        // "//evil.example" and "/\evil.example" are treated by browsers as protocol-relative URLs.
        if (url[1] is '/' or '\\')
        {
            return false;
        }

        // Control characters (tab, newline...) are stripped by browsers and could rebuild "//".
        return !url.Any(char.IsControl);
    }
}
