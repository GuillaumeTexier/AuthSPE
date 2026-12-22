using AuthSPE.Api.Auth;
using AuthSPE.Api.Auth.Mfa;
using AuthSPE.Api.Auth.PasswordReset;
using AuthSPE.Api.Auth.Protection;
using AuthSPE.Api.Data;
using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Mail;
using AuthSPE.Api.OpenApi;
using AuthSPE.Api.Services;
using AuthSPE.Api.Webhooks;
using Microsoft.Extensions.FileProviders;

// "create-admin" is a one-shot maintenance command, not a web host: its arguments must not be
// parsed as configuration.
var isCreateAdmin = args is [AdminBootstrap.CommandName, ..];

var builder = WebApplication.CreateBuilder(isCreateAdmin ? [] : args);

builder.Services.AddControllers();
builder.Services.AddAuthSpeOpenApi();

builder.Services.AddSingleton<IDbConnectionFactory, NpgsqlConnectionFactory>();
builder.Services.AddScoped<IApplicationRepository, ApplicationRepository>();
builder.Services.AddScoped<IUserRepository, UserRepository>();
builder.Services.AddScoped<IApplicationService, ApplicationService>();
builder.Services.AddScoped<IUserService, UserService>();
builder.Services.AddSingleton<IPasswordHasher, PasswordHasher>();

builder.Services.AddAuthSpeAuthentication(builder.Configuration);
builder.Services.AddAuthSpeMfa(builder.Configuration);
builder.Services.AddAuthSpeProtection(builder.Configuration);
builder.Services.AddAuthSpeWebhooks(builder.Configuration);
builder.Services.AddAuthSpeMail(builder.Configuration);
builder.Services.AddAuthSpePasswordReset(builder.Configuration);

var app = builder.Build();

if (isCreateAdmin)
{
    return await AdminBootstrap.RunAsync(app.Services, args[1..]);
}

// API reference: /openapi/v1.json and /scalar, in Development or when ApiDocs:Enabled is true.
if (app.IsApiReferenceEnabled())
{
    app.MapAuthSpeApiReference();
}

// Real client IP, security headers, request limits and timeouts: before static files, which are
// limited too.
app.UseAuthSpeProtection();

// In dev, serve the repo's /frontend folder directly (single source of truth, no copy step).
// At publish time the .csproj copies frontend/** into wwwroot, so the default provider is used there.
var frontendPath = Path.GetFullPath(Path.Combine(app.Environment.ContentRootPath, "..", "..", "..", "frontend"));
if (Directory.Exists(frontendPath))
{
    var frontendProvider = new PhysicalFileProvider(frontendPath);
    app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = frontendProvider });
    app.UseStaticFiles(new StaticFileOptions { FileProvider = frontendProvider });
}
else
{
    app.UseDefaultFiles();
    app.UseStaticFiles();
}

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

await app.RunAsync();
return 0;
