using AuthSPE.Api.OpenApi;

namespace AuthSPE.Api.Auth.Protection;

public static class ProtectionApplicationBuilderExtensions
{
    /// <summary>
    /// Content-Security-Policy of the pages. 'unsafe-eval': Vue compiles the in-DOM templates at run
    /// time. data: images: the TOTP QR code. No inline script or style anywhere in the frontend.
    /// The Scalar API reference (/scalar) has its own, see ApiReferenceExtensions.
    /// </summary>
    public const string ContentSecurityPolicy =
        "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self'; img-src 'self' data:; " +
        "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

    /// <summary>
    /// Front of the pipeline, before static files: real client IP, 503 when password hashing is
    /// saturated, quiet answers to malformed requests, security headers, request limits and timeouts.
    /// </summary>
    public static WebApplication UseAuthSpeProtection(this WebApplication app)
    {
        var reverseProxy = app.Configuration.GetSection(ReverseProxyOptions.SectionName).Get<ReverseProxyOptions>();
        if (reverseProxy?.IsEnabled == true)
        {
            app.UseForwardedHeaders();
        }

        app.Use(async (context, next) =>
        {
            context.Response.OnStarting(() =>
            {
                var headers = context.Response.Headers;
                headers.XContentTypeOptions = "nosniff";
                headers.XFrameOptions = "DENY";
                headers.ContentSecurityPolicy = ApiReferenceExtensions.ContentSecurityPolicyFor(context) ?? ContentSecurityPolicy;
                headers["Referrer-Policy"] = "no-referrer";
                return Task.CompletedTask;
            });

            try
            {
                await next(context);
            }
            catch (BadHttpRequestException e) when (!context.Response.HasStarted)
            {
                // Body too large (413), too slow... Answered here: unhandled, each one would be
                // logged with a full stack trace, which a flood would turn into a flood of logs.
                context.Response.Clear();
                await Results.Problem(title: "Requête refusée.", statusCode: e.StatusCode).ExecuteAsync(context);
            }
            catch (ServerBusyException) when (!context.Response.HasStarted)
            {
                context.Response.Clear();
                context.Response.Headers.RetryAfter = "5";
                await Results.Problem(
                        title: "Service momentanément surchargé. Réessayez dans quelques secondes.",
                        statusCode: StatusCodes.Status503ServiceUnavailable)
                    .ExecuteAsync(context);
            }
        });

        if (!app.Environment.IsDevelopment())
        {
            // Only sent over HTTPS (X-Forwarded-Proto behind the proxy), never to localhost.
            app.UseHsts();
        }

        app.UseRateLimiter();
        app.UseRequestTimeouts();
        return app;
    }
}
