namespace AuthSPE.Api.Webhooks;

public static class WebhookUrl
{
    /// <summary>
    /// An absolute http(s) URL without credentials. HTTPS is expected on the Internet; plain HTTP
    /// remains possible for an application reached on the server's internal network.
    /// </summary>
    public static bool IsValid(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
        && string.IsNullOrEmpty(uri.UserInfo)
        && url!.Length <= 500;
}
