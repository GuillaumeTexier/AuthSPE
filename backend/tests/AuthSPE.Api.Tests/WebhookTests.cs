using System.Security.Cryptography;
using System.Text.Json;
using AuthSPE.Api.Auth;
using AuthSPE.Api.Webhooks;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthSPE.Api.Tests;

public sealed class WebhookTests
{
    private const string Issuer = "https://auth.test";

    private static readonly SigningKeyProvider SigningKeys = new(RSA.Create(2048));

    [Fact]
    public async Task SecurityEventToken_IsASignedSetForTheApplication_WithTheUserGuidOnly()
    {
        var eventGuid = Guid.NewGuid();
        var userGuid = Guid.NewGuid();
        var service = new TokenService(SigningKeys, Options.Create(new JwtOptions { Issuer = Issuer }), TimeProvider.System);

        var token = service.CreateSecurityEventToken("app-escrime", eventGuid, WebhookEvents.ToUri(WebhookEvents.UserUpdated), userGuid);

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(
            token, TokenService.CreateValidationParameters(SigningKeys, Issuer, "app-escrime"));
        Assert.True(result.IsValid, result.Exception?.Message);

        var jwt = new JsonWebToken(token);
        Assert.Equal("secevent+jwt", jwt.Typ);
        Assert.Equal("RS256", jwt.Alg);
        Assert.Equal(SigningKeys.KeyId, jwt.Kid);
        Assert.Equal(eventGuid.ToString(), jwt.Id);
        Assert.Equal("webhook", jwt.GetClaim("token_use").Value);
        Assert.False(jwt.TryGetClaim("sub", out _));
        Assert.False(jwt.TryGetClaim("email", out _));

        using var events = JsonDocument.Parse(jwt.GetClaim("events").Value);
        var single = Assert.Single(events.RootElement.EnumerateObject());
        Assert.Equal("urn:authspe:event:user-updated", single.Name);
        Assert.Equal(userGuid.ToString(), single.Value.GetProperty("user_guid").GetString());
    }

    [Fact]
    public void SecurityEventToken_IsRefusedWhereAccessTokensAreExpected()
    {
        // Same key and issuer as access tokens: what keeps it out of the API is the token_use claim,
        // which no authentication scheme accepts as "webhook".
        var service = new TokenService(SigningKeys, Options.Create(new JwtOptions { Issuer = Issuer }), TimeProvider.System);
        var jwt = new JsonWebToken(service.CreateSecurityEventToken(AuthConstants.ApiAudience, Guid.NewGuid(), "urn:authspe:event:test", null));

        Assert.NotEqual(AuthConstants.TokenUses.Client, jwt.GetClaim("token_use").Value);
        Assert.NotEqual(AuthConstants.TokenUses.User, jwt.GetClaim("token_use").Value);
    }

    [Theory]
    [InlineData(1, 60)]
    [InlineData(2, 300)]
    [InlineData(5, 43200)]
    public void RetryDelays_FollowTheSchedule(int attemptsMade, int expectedSeconds)
    {
        Assert.Equal(TimeSpan.FromSeconds(expectedSeconds), new WebhookOptions().RetryDelayAfter(attemptsMade));
    }

    [Fact]
    public void RetryDelays_GiveUpAfterTheLastOne_AndRejectGarbage()
    {
        Assert.Null(new WebhookOptions().RetryDelayAfter(6));
        Assert.True(new WebhookOptions().IsValid());
        Assert.False(new WebhookOptions { RetryDelaysSeconds = "60,abc" }.IsValid());
        Assert.False(new WebhookOptions { RetryDelaysSeconds = "60,-5" }.IsValid());
        Assert.False(new WebhookOptions { LeaseSeconds = 5, TimeoutSeconds = 10 }.IsValid());
    }

    [Theory]
    [InlineData("https://app.exemple.fr/webhooks/authspe", true)]
    [InlineData("http://intranet-app:8080/hook", true)]
    [InlineData("ftp://app.exemple.fr/hook", false)]
    [InlineData("/webhooks/authspe", false)]
    [InlineData("https://user:secret@app.exemple.fr/hook", false)]
    [InlineData("pas une url", false)]
    [InlineData(null, false)]
    public void WebhookUrl_AcceptsOnlyAbsoluteHttpUrlsWithoutCredentials(string? url, bool expected)
    {
        Assert.Equal(expected, WebhookUrl.IsValid(url));
    }
}
