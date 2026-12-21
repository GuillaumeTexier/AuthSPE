using System.Globalization;
using System.Threading.RateLimiting;
using AuthSPE.Api.Data.Repositories;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Auth;

public static class AuthServiceCollectionExtensions
{
    /// <summary>
    /// Registers token issuance, the three JWT bearer schemes, the authorization policies and the
    /// brute-force rate limiter. All schemes share the same RSA public key.
    /// </summary>
    public static IServiceCollection AddAuthSpeAuthentication(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<JwtOptions>()
            .Bind(configuration.GetSection(JwtOptions.SectionName))
            .Validate(o => Uri.TryCreate(o.Issuer, UriKind.Absolute, out _), "Jwt:Issuer must be the absolute public URL of AuthSPE.")
            .ValidateOnStart();

        services.AddSingleton(sp =>
        {
            var jwtOptions = sp.GetRequiredService<IOptions<JwtOptions>>().Value;
            var environment = sp.GetRequiredService<IHostEnvironment>();
            var keyPath = Path.Combine(environment.ContentRootPath, jwtOptions.SigningKeyPath);
            return SigningKeyProvider.LoadOrCreate(keyPath, createIfMissing: environment.IsDevelopment());
        });
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<TokenService>();
        services.AddScoped<IAuthorizationCodeRepository, AuthorizationCodeRepository>();

        services.AddAuthentication(AuthConstants.SessionScheme)
            .AddJwtBearer(AuthConstants.SessionScheme)
            .AddJwtBearer(AuthConstants.ClientBearerScheme)
            .AddJwtBearer(AuthConstants.UserAccessScheme);

        ConfigureScheme(services, AuthConstants.SessionScheme, AuthConstants.SessionAudience, options =>
        {
            options.Events = new JwtBearerEvents
            {
                // The session JWT only ever travels in the HttpOnly cookie, never in a header.
                OnMessageReceived = context =>
                {
                    var token = context.Request.Cookies[AuthConstants.SessionCookieName];
                    if (string.IsNullOrEmpty(token))
                    {
                        context.NoResult();
                    }
                    else
                    {
                        context.Token = token;
                    }

                    return Task.CompletedTask;
                },
                // Re-reads the user on each request: deactivation and admin removal apply at once.
                OnTokenValidated = async context =>
                {
                    if (!HasTokenUse(context, AuthConstants.TokenUses.Session)
                        || !Guid.TryParse(context.Principal!.FindFirst(AuthConstants.Claims.Subject)?.Value, out var userGuid))
                    {
                        context.Fail("Not a session token.");
                        return;
                    }

                    var users = context.HttpContext.RequestServices.GetRequiredService<IUserRepository>();
                    var user = await users.GetByGuidAsync(userGuid, context.HttpContext.RequestAborted);
                    if (user is null || !user.IsActive)
                    {
                        context.Fail("Unknown or inactive user.");
                        return;
                    }

                    var identity = (System.Security.Claims.ClaimsIdentity)context.Principal.Identity!;
                    identity.AddClaim(new(AuthConstants.Claims.IsAdmin, user.IsAdmin ? "true" : "false"));
                }
            };
        });

        ConfigureScheme(services, AuthConstants.ClientBearerScheme, AuthConstants.ApiAudience, options =>
        {
            options.Events = new JwtBearerEvents
            {
                // The application may have been deactivated or lost its API right since the token was issued.
                OnTokenValidated = async context =>
                {
                    var clientId = context.Principal!.FindFirst(AuthConstants.Claims.ClientId)?.Value;
                    if (!HasTokenUse(context, AuthConstants.TokenUses.Client) || string.IsNullOrEmpty(clientId))
                    {
                        context.Fail("Not a client token.");
                        return;
                    }

                    var applications = context.HttpContext.RequestServices.GetRequiredService<IApplicationRepository>();
                    var application = await applications.GetSecretByClientIdAsync(clientId, context.HttpContext.RequestAborted);
                    if (application is null || !application.IsActive || !application.AllowUserApi)
                    {
                        context.Fail("Application inactive or not allowed to use the user API.");
                    }
                }
            };
        });

        // User access tokens are issued with the client_id as audience: the audience is not checked
        // here, token_use is. They are only accepted by /oauth/userinfo.
        ConfigureScheme(services, AuthConstants.UserAccessScheme, audience: null, options =>
        {
            options.Events = new JwtBearerEvents
            {
                OnTokenValidated = context =>
                {
                    if (!HasTokenUse(context, AuthConstants.TokenUses.User))
                    {
                        context.Fail("Not a user access token.");
                    }

                    return Task.CompletedTask;
                }
            };
        });

        services.AddAuthorizationBuilder()
            .AddPolicy(AuthConstants.SessionPolicy, policy => policy
                .AddAuthenticationSchemes(AuthConstants.SessionScheme)
                .RequireAuthenticatedUser())
            .AddPolicy(AuthConstants.AdminPolicy, policy => policy
                .AddAuthenticationSchemes(AuthConstants.SessionScheme)
                .RequireClaim(AuthConstants.Claims.IsAdmin, "true"))
            .AddPolicy(AuthConstants.AdminOrUserApiPolicy, policy => policy
                .AddAuthenticationSchemes(AuthConstants.SessionScheme, AuthConstants.ClientBearerScheme)
                .RequireAssertion(context =>
                    context.User.HasClaim(AuthConstants.Claims.IsAdmin, "true")
                    || context.User.HasClaim(AuthConstants.Claims.TokenUse, AuthConstants.TokenUses.Client)))
            .AddPolicy(AuthConstants.UserInfoPolicy, policy => policy
                .AddAuthenticationSchemes(AuthConstants.UserAccessScheme)
                .RequireAuthenticatedUser());

        // Brute-force guard on the endpoints that check a password or a client secret.
        // Global DDoS protection is Phase 5.
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = (context, _) =>
            {
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                {
                    context.HttpContext.Response.Headers.RetryAfter =
                        ((int)retryAfter.TotalSeconds).ToString(CultureInfo.InvariantCulture);
                }

                return ValueTask.CompletedTask;
            };
            options.AddPolicy(AuthConstants.AuthRateLimitPolicy, httpContext =>
                RateLimitPartition.GetFixedWindowLimiter(
                    httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = 10,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0
                    }));
        });

        return services;
    }

    private static void ConfigureScheme(
        IServiceCollection services,
        string scheme,
        string? audience,
        Action<JwtBearerOptions> configureEvents)
    {
        services.AddOptions<JwtBearerOptions>(scheme)
            .Configure<SigningKeyProvider, IOptions<JwtOptions>>((options, signingKeys, jwtOptions) =>
            {
                options.MapInboundClaims = false;
                options.TokenValidationParameters =
                    TokenService.CreateValidationParameters(signingKeys, jwtOptions.Value.Issuer, audience);
                configureEvents(options);
            });
    }

    private static bool HasTokenUse(TokenValidatedContext context, string expected) =>
        context.Principal?.HasClaim(AuthConstants.Claims.TokenUse, expected) == true;
}
