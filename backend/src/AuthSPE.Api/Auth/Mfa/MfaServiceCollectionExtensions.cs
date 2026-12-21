using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Services;
using Fido2NetLib;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Auth.Mfa;

public static class MfaServiceCollectionExtensions
{
    /// <summary>
    /// Registers the second factors: TOTP secret encryption (key file), WebAuthn (relying party =
    /// the public URL in Jwt:Issuer), the MFA repository and service.
    /// </summary>
    public static IServiceCollection AddAuthSpeMfa(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<MfaOptions>()
            .Bind(configuration.GetSection(MfaOptions.SectionName))
            .Validate(o => o.LoginChallengeLifetimeSeconds > 0 && o.MaxAttempts > 0 && o.RegistrationLifetimeSeconds > 0,
                "Mfa lifetimes and MaxAttempts must be positive.")
            .ValidateOnStart();

        services.AddSingleton(sp =>
        {
            var mfaOptions = sp.GetRequiredService<IOptions<MfaOptions>>().Value;
            var environment = sp.GetRequiredService<IHostEnvironment>();
            var keyPath = Path.Combine(environment.ContentRootPath, mfaOptions.EncryptionKeyPath);
            return MfaSecretProtector.LoadOrCreate(keyPath, createIfMissing: environment.IsDevelopment());
        });

        // WebAuthn binds every credential to the relying party: the host and origin of AuthSPE's
        // public URL. Changing Jwt:Issuer's host makes the registered keys unusable.
        services.AddSingleton<IFido2>(sp =>
        {
            var issuer = new Uri(sp.GetRequiredService<IOptions<JwtOptions>>().Value.Issuer);
            return new Fido2(new Fido2Configuration
            {
                RPID = issuer.Host,
                RPName = "AuthSPE — Stade Poitevin Escrime",
                Origins = new HashSet<string> { issuer.GetLeftPart(UriPartial.Authority) },
                TimestampDriftTolerance = 300_000
            });
        });

        services.AddScoped<IMfaRepository, MfaRepository>();
        services.AddScoped<MfaService>();

        return services;
    }
}
