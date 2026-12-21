using Scalar.AspNetCore;

namespace AuthSPE.Api.OpenApi;

/// <summary>
/// OpenAPI document (/openapi/v1.json) and its Scalar reference (/scalar). Served in Development, and
/// elsewhere only when ApiDocs:Enabled is true.
/// </summary>
public static class ApiReferenceExtensions
{
    public const string EnabledKey = "ApiDocs:Enabled";

    public static IServiceCollection AddAuthSpeOpenApi(this IServiceCollection services) =>
        services.AddOpenApi(options =>
        {
            options.AddDocumentTransformer<AuthSpeDocumentTransformer>();
            options.AddOperationTransformer<AuthSpeOperationTransformer>();
        });

    public static bool IsApiReferenceEnabled(this WebApplication app) =>
        app.Environment.IsDevelopment() || app.Configuration.GetValue<bool>(EnabledKey);

    public static WebApplication MapAuthSpeApiReference(this WebApplication app)
    {
        app.MapOpenApi();
        app.MapScalarApiReference(options => options
            .WithTitle("AuthSPE — Documentation de l'API")
            .WithLocalization(new ScalarLocalizationOptions { Locale = "fr" })
            .WithNonce()
            // Nothing leaves the server: no telemetry, no AI assistant, no third-party links, and none
            // of Scalar's own promotions (its developer toolbar offers hosting for .NET apps).
            .DisableTelemetry()
            .DisableAgent()
            .DisableMcp()
            .HideOpenInAiLinks()
            .HideDeveloperTools()
            .WithDotNetFlag(false)
            .AddPreferredSecuritySchemes(AuthSpeDocumentTransformer.ClientCredentialsScheme)
            .AddClientCredentialsFlow(AuthSpeDocumentTransformer.ClientCredentialsScheme, flow => flow
                .WithCredentialsLocation(CredentialsLocation.Header))
            .AddAuthorizationCodeFlow(AuthSpeDocumentTransformer.UserAccessScheme, flow => flow
                .WithPkce(Pkce.Sha256)
                .WithCredentialsLocation(CredentialsLocation.Header)));
        return app;
    }

    /// <summary>
    /// The Scalar page needs its own Content-Security-Policy: its bootstrap script is inline (allowed by
    /// the per-request nonce Scalar emits) and its components inject styles at run time. Null for any
    /// other response, which keeps the strict policy of the pages.
    /// </summary>
    public static string? ContentSecurityPolicyFor(HttpContext context) =>
        context.Items.TryGetValue(ScalarOptions.NonceHttpContextItemKey, out var value) && value is string nonce
            ? $"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
              "font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; " +
              "frame-ancestors 'none'; form-action 'self'"
            : null;
}
