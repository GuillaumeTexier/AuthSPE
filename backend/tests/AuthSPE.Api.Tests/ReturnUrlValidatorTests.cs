using AuthSPE.Api.Auth;

namespace AuthSPE.Api.Tests;

public sealed class ReturnUrlValidatorTests
{
    [Theory]
    [InlineData("/")]
    [InlineData("/pages/users.html")]
    [InlineData("/oauth/authorize?response_type=code&client_id=app&redirect_uri=https%3A%2F%2Fapp.example%2Fcb")]
    public void IsLocal_AcceptsLocalPaths(string url)
    {
        Assert.True(ReturnUrlValidator.IsLocal(url));
    }

    [Theory]
    [InlineData("https://evil.example")]
    [InlineData("//evil.example")]
    [InlineData("/\\evil.example")]
    [InlineData("/\t/evil.example")]
    [InlineData("/\n/evil.example")]
    [InlineData("javascript:alert(1)")]
    [InlineData("pages/users.html")]
    [InlineData("")]
    [InlineData(null)]
    public void IsLocal_RejectsExternalOrAmbiguousUrls(string? url)
    {
        Assert.False(ReturnUrlValidator.IsLocal(url));
    }
}
