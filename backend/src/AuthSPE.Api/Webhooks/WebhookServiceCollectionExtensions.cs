using AuthSPE.Api.Data.Repositories;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Webhooks;

public static class WebhookServiceCollectionExtensions
{
    public static IServiceCollection AddAuthSpeWebhooks(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<WebhookOptions>()
            .Bind(configuration.GetSection(WebhookOptions.SectionName))
            .Validate(o => o.IsValid(), "Webhooks: positive values, LeaseSeconds above TimeoutSeconds, RetryDelaysSeconds as \"60,300,...\".")
            .ValidateOnStart();

        services.AddSingleton<WebhookSignal>();
        services.AddScoped<IWebhookRepository, WebhookRepository>();

        // No redirect: the application answers at the declared URL, a redirection is a failure (and
        // could otherwise send the notification to an address nobody declared).
        services.AddHttpClient(WebhookDispatcher.HttpClientName, (sp, client) =>
            {
                client.Timeout = TimeSpan.FromSeconds(sp.GetRequiredService<IOptions<WebhookOptions>>().Value.TimeoutSeconds);
                client.DefaultRequestHeaders.UserAgent.ParseAdd("AuthSPE-Webhook/1.0");
            })
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(5)
            });

        services.AddHostedService<WebhookDispatcher>();
        return services;
    }
}
