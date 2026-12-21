using AuthSPE.Api.Auth;

namespace AuthSPE.Api.Tests;

public sealed class PkceTests
{
    // RFC 7636 Appendix B test vector.
    private const string RfcVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string RfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    [Fact]
    public void ComputeChallenge_MatchesRfc7636TestVector()
    {
        Assert.Equal(RfcChallenge, Pkce.ComputeChallenge(RfcVerifier));
    }

    [Fact]
    public void Verify_AcceptsMatchingVerifier()
    {
        Assert.True(Pkce.Verify(RfcVerifier, RfcChallenge));
    }

    [Theory]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXx")] // one character changed
    [InlineData("tooshort")]                                    // fewer than 43 characters
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk!")] // forbidden character
    [InlineData("")]
    [InlineData(null)]
    public void Verify_RejectsWrongOrMalformedVerifier(string? verifier)
    {
        Assert.False(Pkce.Verify(verifier, RfcChallenge));
    }

    [Fact]
    public void Verify_RejectsPlainMethodUsage()
    {
        // With "plain", the challenge would be the verifier itself: it must not verify.
        Assert.False(Pkce.Verify(RfcVerifier, RfcVerifier));
    }

    [Theory]
    [InlineData("S256", true)]
    [InlineData("plain", false)]
    [InlineData("s256", false)]
    [InlineData(null, false)]
    public void IsSupportedMethod_OnlyAcceptsS256(string? method, bool expected)
    {
        Assert.Equal(expected, Pkce.IsSupportedMethod(method));
    }

    [Theory]
    [InlineData(RfcChallenge, true)]
    [InlineData("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c", false)]   // 42 characters
    [InlineData("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c=", false)]  // padding
    [InlineData("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM", false)]  // standard base64
    [InlineData(null, false)]
    public void IsValidChallenge_RequiresBase64UrlSha256(string? challenge, bool expected)
    {
        Assert.Equal(expected, Pkce.IsValidChallenge(challenge));
    }
}
