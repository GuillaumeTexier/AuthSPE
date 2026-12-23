using System.Security.Cryptography;
using AuthSPE.Api.Auth;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthSPE.Api.Tests;

public sealed class TokenServiceTests
{
    private const string Issuer = "https://auth.test";

    private static readonly SigningKeyProvider SigningKeys = new(RSA.Create(2048));

    private static readonly UserTokenSubject User = new(
        Guid.Parse("6f1c2f43-4c39-4a0a-9a35-2f6f0f0c8c11"), "jean.dupont", "jean.dupont@example.org", "Jean", "Dupont", "123456");

    [Fact]
    public async Task UserAccessToken_ValidatesWithPublicKey_AndCarriesUserClaims()
    {
        var token = CreateService(DateTimeOffset.UtcNow).CreateUserAccessToken(User, "app-escrime");

        var result = await ValidateAsync(token.Token, SigningKeys, audience: "app-escrime");

        Assert.True(result.IsValid, result.Exception?.Message);
        Assert.Equal(User.UserGuid.ToString(), result.Claims["sub"]);
        Assert.Equal("user", result.Claims["token_use"]);
        Assert.Equal("jean.dupont", result.Claims["preferred_username"]);
        Assert.Equal("jean.dupont@example.org", result.Claims["email"]);
        Assert.Equal("Jean", result.Claims["given_name"]);
        Assert.Equal("Dupont", result.Claims["family_name"]);
        Assert.Equal("123456", result.Claims["licence"]);
        Assert.Equal(900, token.ExpiresInSeconds);
    }

    [Fact]
    public void Token_IsSignedWithRs256_AndCarriesKid()
    {
        var token = CreateService(DateTimeOffset.UtcNow).CreateClientAccessToken("app-escrime");

        var jwt = new JsonWebToken(token.Token);

        Assert.Equal("RS256", jwt.Alg);
        Assert.Equal(SigningKeys.KeyId, jwt.Kid);
        Assert.False(string.IsNullOrEmpty(jwt.Kid));
    }

    [Fact]
    public async Task ClientAccessToken_IsRejectedForAnotherAudience()
    {
        var token = CreateService(DateTimeOffset.UtcNow).CreateClientAccessToken("app-escrime");

        Assert.True((await ValidateAsync(token.Token, SigningKeys, AuthConstants.ApiAudience)).IsValid);
        Assert.False((await ValidateAsync(token.Token, SigningKeys, "app-escrime")).IsValid);
    }

    [Fact]
    public async Task UserAccessToken_IsRejectedAsApiToken()
    {
        var token = CreateService(DateTimeOffset.UtcNow).CreateUserAccessToken(User, "app-escrime");

        var result = await ValidateAsync(token.Token, SigningKeys, AuthConstants.ApiAudience);

        Assert.False(result.IsValid);
    }

    [Fact]
    public async Task ExpiredToken_IsRejected()
    {
        // Issued 20 minutes ago with a 15-minute lifetime (beyond the 30-second clock skew).
        var token = CreateService(DateTimeOffset.UtcNow.AddMinutes(-20)).CreateUserAccessToken(User, "app-escrime");

        var result = await ValidateAsync(token.Token, SigningKeys, audience: "app-escrime");

        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenExpiredException>(result.Exception);
    }

    [Fact]
    public async Task TokenSignedWithAnotherKey_IsRejected()
    {
        var token = CreateService(DateTimeOffset.UtcNow).CreateClientAccessToken("app-escrime");

        var result = await ValidateAsync(token.Token, new SigningKeyProvider(RSA.Create(2048)), AuthConstants.ApiAudience);

        Assert.False(result.IsValid);
    }

    private static TokenService CreateService(DateTimeOffset now) =>
        new(SigningKeys, Options.Create(new JwtOptions { Issuer = Issuer }), new FixedTimeProvider(now));

    private static Task<TokenValidationResult> ValidateAsync(string token, SigningKeyProvider keys, string audience) =>
        new JsonWebTokenHandler().ValidateTokenAsync(token, TokenService.CreateValidationParameters(keys, Issuer, audience));

    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
