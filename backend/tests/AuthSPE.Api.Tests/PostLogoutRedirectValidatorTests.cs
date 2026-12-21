using AuthSPE.Api.Auth;
using AuthSPE.Api.Models.Entities;

namespace AuthSPE.Api.Tests;

public sealed class PostLogoutRedirectValidatorTests
{
    private static ApplicationEntity CreateApplication(bool isActive = true) => new()
    {
        ClientId = "app-escrime",
        Url = "https://app.example.org/",
        IsActive = isActive,
        RedirectUris = ["https://app.example.org/signin-callback"]
    };

    [Theory]
    [InlineData("https://app.example.org/")]
    [InlineData("https://app.example.org/signin-callback")]
    public void IsAllowed_AcceptsTheApplicationUrlOrADeclaredRedirectUri(string uri)
    {
        Assert.True(PostLogoutRedirectValidator.IsAllowed(CreateApplication(), uri));
    }

    [Theory]
    [InlineData("https://APP.example.org/")]
    [InlineData("https://app.example.org")]
    [InlineData("https://app.example.org/signin-callback/")]
    [InlineData("https://app.example.org/signin-callback?next=https://evil.example")]
    [InlineData("http://app.example.org/")]
    [InlineData("https://evil.example/")]
    [InlineData("https://app.example.org.evil.example/")]
    [InlineData("")]
    [InlineData(null)]
    public void IsAllowed_RejectsAnyOtherUri(string? uri)
    {
        Assert.False(PostLogoutRedirectValidator.IsAllowed(CreateApplication(), uri));
    }

    [Fact]
    public void IsAllowed_RejectsInactiveApplications()
    {
        Assert.False(PostLogoutRedirectValidator.IsAllowed(CreateApplication(isActive: false), "https://app.example.org/"));
    }
}
