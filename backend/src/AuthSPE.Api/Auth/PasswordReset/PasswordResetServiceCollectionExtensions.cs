using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Services;

namespace AuthSPE.Api.Auth.PasswordReset;

public static class PasswordResetServiceCollectionExtensions
{
    public static IServiceCollection AddAuthSpePasswordReset(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<PasswordResetOptions>()
            .Bind(configuration.GetSection(PasswordResetOptions.SectionName))
            .Validate(o => o.IsValid(), "PasswordReset: LifetimeMinutes between 1 and 1440, MaxPerHour positive.")
            .ValidateOnStart();

        services.AddSingleton<PasswordResetQueue>();
        services.AddScoped<IPasswordResetRepository, PasswordResetRepository>();
        services.AddScoped<PasswordResetService>();
        services.AddHostedService<PasswordResetWorker>();
        return services;
    }
}
