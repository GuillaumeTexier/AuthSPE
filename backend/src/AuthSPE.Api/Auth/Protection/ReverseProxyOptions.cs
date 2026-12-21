using System.Net;

namespace AuthSPE.Api.Auth.Protection;

/// <summary>
/// The reverse proxy (nginx, Traefik, Caddy, IIS...) whose X-Forwarded-For / X-Forwarded-Proto
/// headers are trusted (section "ReverseProxy"). Every limit is per client IP: behind a proxy,
/// without this, all users would share the proxy's address and a single limit.
/// Both lists are comma-separated, to fit in one environment variable. Both empty (the default):
/// AuthSPE is reached directly and no forwarded header is ever believed.
/// </summary>
public sealed class ReverseProxyOptions
{
    public const string SectionName = "ReverseProxy";

    /// <summary>Proxy addresses, e.g. "10.0.0.5, ::1".</summary>
    public string? KnownProxies { get; set; }

    /// <summary>Proxy networks in CIDR notation, e.g. "172.16.0.0/12".</summary>
    public string? KnownNetworks { get; set; }

    public IReadOnlyList<IPAddress> ParseProxies() =>
        Split(KnownProxies).Select(value => IsFullAddress(value) && IPAddress.TryParse(value, out var address)
            ? address
            : throw new InvalidOperationException($"ReverseProxy:KnownProxies: \"{value}\" is not an IP address.")).ToList();

    public IReadOnlyList<IPNetwork> ParseNetworks() =>
        Split(KnownNetworks).Select(value => IsFullAddress(value.Split('/')[0]) && IPNetwork.TryParse(value, out var network)
            ? network
            : throw new InvalidOperationException($"ReverseProxy:KnownNetworks: \"{value}\" is not a CIDR network (e.g. 172.16.0.0/12).")).ToList();

    public bool IsEnabled => ParseProxies().Count > 0 || ParseNetworks().Count > 0;

    /// <summary>
    /// IPAddress.TryParse also accepts legacy short IPv4 forms ("10.0.0" is read as 10.0.0.0): a typo
    /// must not silently trust another address, so IPv4 needs its four parts.
    /// </summary>
    private static bool IsFullAddress(string value) =>
        value.Contains(':') || value.Count(c => c == '.') == 3;

    private static IEnumerable<string> Split(string? list) =>
        (list ?? string.Empty).Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
