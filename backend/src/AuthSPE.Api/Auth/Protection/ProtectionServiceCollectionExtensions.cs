using System.Collections.Concurrent;
using System.Threading.RateLimiting;
using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Services;
using Microsoft.AspNetCore.Http.Timeouts;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace AuthSPE.Api.Auth.Protection;

/// <summary>
/// Phase 5: protection against floods and password guessing. Request limits per client IP (global,
/// sign-in, second factor), per-account lockout, a bounded number of concurrent password hashes,
/// request timeouts, trusted reverse proxy, and Kestrel limits ("Kestrel:Limits" section).
/// </summary>
public static class ProtectionServiceCollectionExtensions
{
    public static IServiceCollection AddAuthSpeProtection(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<ProtectionOptions>()
            .Bind(configuration.GetSection(ProtectionOptions.SectionName))
            .Validate(o => o.IsValid(), "Protection: limits must be positive and lockout delays increasing.")
            .ValidateOnStart();

        var protection = configuration.GetSection(ProtectionOptions.SectionName).Get<ProtectionOptions>() ?? new ProtectionOptions();
        var reverseProxy = configuration.GetSection(ReverseProxyOptions.SectionName).Get<ReverseProxyOptions>() ?? new ReverseProxyOptions();

        ConfigureForwardedHeaders(services, reverseProxy);

        // Connection, size and timeout limits ("Kestrel:Limits") and the Server header: not bound
        // from configuration by default.
        services.Configure<KestrelServerOptions>(configuration.GetSection("Kestrel"));

        services.AddSingleton<PasswordHashGate>();
        services.AddScoped<ILoginThrottleRepository, LoginThrottleRepository>();
        services.AddScoped<LoginProtectionService>();

        services.AddRequestTimeouts(options =>
            options.DefaultPolicy = new RequestTimeoutPolicy { Timeout = TimeSpan.FromSeconds(protection.RequestTimeoutSeconds) });

        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = OnRejectedAsync;

            // Every request, static files included.
            options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
                PerIpPerMinute(context, "global", protection.GlobalPermitPerMinute));

            options.AddPolicy(AuthConstants.AuthRateLimitPolicy, context =>
                PerIpPerMinute(context, AuthConstants.AuthRateLimitPolicy, protection.AuthPermitPerMinute));
            options.AddPolicy(AuthConstants.MfaRateLimitPolicy, context =>
                PerIpPerMinute(context, AuthConstants.MfaRateLimitPolicy, protection.MfaPermitPerMinute));
        });

        return services;
    }

    /// <summary>Client IP as seen after the forwarded-headers middleware (the proxy's own address if none is trusted).</summary>
    public static string ClientIp(HttpContext context) =>
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    private static RateLimitPartition<string> PerIpPerMinute(HttpContext context, string name, int permitLimit) =>
        RateLimitPartition.GetSlidingWindowLimiter(
            $"{name}:{ClientIp(context)}",
            _ => new SlidingWindowRateLimiterOptions
            {
                PermitLimit = permitLimit,
                Window = TimeSpan.FromMinutes(1),
                SegmentsPerWindow = 6,
                QueueLimit = 0
            });

    private static void ConfigureForwardedHeaders(IServiceCollection services, ReverseProxyOptions reverseProxy)
    {
        // Parsed here so that a typo fails at startup, not at the first request.
        var proxies = reverseProxy.ParseProxies();
        var networks = reverseProxy.ParseNetworks();

        services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            // Only the last hop, added by our own proxy, is believed; anything before it is client-supplied.
            options.ForwardLimit = 1;
            options.KnownProxies.Clear();
            options.KnownIPNetworks.Clear();
            foreach (var proxy in proxies)
            {
                options.KnownProxies.Add(proxy);
            }

            foreach (var network in networks)
            {
                options.KnownIPNetworks.Add(network);
            }
        });
    }

    // One warning per IP and minute at most: a flood must not also flood the logs.
    private static readonly ConcurrentDictionary<string, DateTimeOffset> LastRejectionLog = new();

    private static async ValueTask OnRejectedAsync(OnRejectedContext context, CancellationToken cancellationToken)
    {
        var httpContext = context.HttpContext;
        var retryAfter = context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var value) && value > TimeSpan.Zero
            ? value
            : TimeSpan.FromSeconds(10);

        var ip = ClientIp(httpContext);
        var now = DateTimeOffset.UtcNow;
        if (!LastRejectionLog.TryGetValue(ip, out var last) || now - last > TimeSpan.FromMinutes(1))
        {
            if (LastRejectionLog.Count > 10_000)
            {
                LastRejectionLog.Clear();
            }

            LastRejectionLog[ip] = now;
            httpContext.RequestServices.GetRequiredService<ILoggerFactory>()
                .CreateLogger("AuthSPE.Protection")
                .LogWarning("Rate limit reached by {ClientIp} on {Method} {Path}.", ip, httpContext.Request.Method, httpContext.Request.Path);
        }

        httpContext.Response.Headers.RetryAfter = ProtectionMessages.RetryAfterHeader(retryAfter);
        await Results.Problem(
                title: $"Trop de tentatives. Réessayez dans {ProtectionMessages.Delay(retryAfter)}.",
                statusCode: StatusCodes.Status429TooManyRequests)
            .ExecuteAsync(httpContext);
    }
}
