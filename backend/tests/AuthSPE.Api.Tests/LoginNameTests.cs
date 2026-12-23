using AuthSPE.Api.Auth;

namespace AuthSPE.Api.Tests;

public sealed class LoginNameTests
{
    [Theory]
    [InlineData("jean.dupont")]
    [InlineData("elodie.le-gall2")]
    [InlineData("a_b")]
    [InlineData("123")]
    public void Check_Accepts(string login) => Assert.Null(LoginName.Check(login));

    [Theory]
    [InlineData("")]
    [InlineData("ab")]
    [InlineData(".jean")]
    [InlineData("jean-")]
    [InlineData("jean dupont")]
    [InlineData("jean@example.org")]
    [InlineData("élodie")]
    [InlineData("Jean")]
    [InlineData("jean\n")]
    public void Check_Refuses(string login) => Assert.NotNull(LoginName.Check(login));

    [Fact]
    public void Check_LimitsTheLength()
    {
        Assert.Null(LoginName.Check(new string('a', LoginName.MaxLength)));
        Assert.NotNull(LoginName.Check(new string('a', LoginName.MaxLength + 1)));
    }

    [Fact]
    public void Normalize_TrimsAndLowers()
    {
        Assert.Equal("jean.dupont", LoginName.Normalize(" Jean.DUPONT "));
        Assert.Equal("", LoginName.Normalize(null));
    }
}
