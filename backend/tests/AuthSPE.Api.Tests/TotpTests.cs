using System.Text;
using AuthSPE.Api.Auth.Mfa;

namespace AuthSPE.Api.Tests;

public sealed class TotpTests
{
    // RFC 6238 appendix B, SHA-1 seed.
    private static readonly byte[] RfcSecret = Encoding.ASCII.GetBytes("12345678901234567890");

    [Theory]
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1111111111L, "14050471")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    [InlineData(20000000000L, "65353130")]
    public void ComputeCode_MatchesRfc6238Vectors(long unixTime, string expected)
    {
        var step = Totp.GetStep(DateTimeOffset.FromUnixTimeSeconds(unixTime));

        Assert.Equal(expected, Totp.ComputeCode(RfcSecret, step, digits: 8));
        // Authenticator apps use 6 digits: the last 6 of the same truncated value.
        Assert.Equal(expected[2..], Totp.ComputeCode(RfcSecret, step));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1)]
    public void TryVerify_AcceptsOneStepOfDrift(int stepOffset)
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var step = Totp.GetStep(now) + stepOffset;

        Assert.True(Totp.TryVerify(RfcSecret, Totp.ComputeCode(RfcSecret, step), now, out var matched));
        Assert.Equal(step, matched);
    }

    [Theory]
    [InlineData(-2)]
    [InlineData(2)]
    public void TryVerify_RejectsCodesOutsideTheWindow(int stepOffset)
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var code = Totp.ComputeCode(RfcSecret, Totp.GetStep(now) + stepOffset);

        Assert.False(Totp.TryVerify(RfcSecret, code, now, out _));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("12a456")]
    public void TryVerify_RejectsMalformedCodes(string? code)
    {
        Assert.False(Totp.TryVerify(RfcSecret, code, DateTimeOffset.UtcNow, out _));
    }

    [Fact]
    public void TryVerify_IgnoresSpaces()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
        var code = Totp.ComputeCode(RfcSecret, Totp.GetStep(now));

        Assert.True(Totp.TryVerify(RfcSecret, $"{code[..3]} {code[3..]}", now, out _));
    }

    [Fact]
    public void BuildUri_FollowsKeyUriFormat()
    {
        var uri = Totp.BuildUri("Stade Poitevin Escrime", "jean.dupont@example.org", RfcSecret);

        Assert.Equal(
            "otpauth://totp/Stade%20Poitevin%20Escrime%3Ajean.dupont%40example.org" +
            "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Stade%20Poitevin%20Escrime&algorithm=SHA1&digits=6&period=30",
            uri);
    }

    [Fact]
    public void GenerateSecret_Returns160RandomBits()
    {
        var first = Totp.GenerateSecret();

        Assert.Equal(20, first.Length);
        Assert.NotEqual(first, Totp.GenerateSecret());
    }
}
