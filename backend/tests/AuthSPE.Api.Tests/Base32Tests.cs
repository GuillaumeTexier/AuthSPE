using System.Text;
using AuthSPE.Api.Auth.Mfa;

namespace AuthSPE.Api.Tests;

public sealed class Base32Tests
{
    // RFC 4648 §10, padding removed.
    [Theory]
    [InlineData("", "")]
    [InlineData("f", "MY")]
    [InlineData("fo", "MZXQ")]
    [InlineData("foo", "MZXW6")]
    [InlineData("foob", "MZXW6YQ")]
    [InlineData("fooba", "MZXW6YTB")]
    [InlineData("foobar", "MZXW6YTBOI")]
    public void Encode_MatchesRfc4648Vectors(string input, string expected)
    {
        Assert.Equal(expected, Base32.Encode(Encoding.ASCII.GetBytes(input)));
    }

    [Theory]
    [InlineData("MZXW6YTBOI", "foobar")]
    [InlineData("MZXW6YTBOI======", "foobar")]
    [InlineData("mzxw 6ytb-oi", "foobar")]
    public void TryDecode_IgnoresCasePaddingSpacesAndDashes(string input, string expected)
    {
        Assert.True(Base32.TryDecode(input, out var data));
        Assert.Equal(expected, Encoding.ASCII.GetString(data));
    }

    [Theory]
    [InlineData("MZXW1")]
    [InlineData("MZXW8")]
    [InlineData("MZ!W6")]
    public void TryDecode_RejectsCharactersOutsideTheAlphabet(string input)
    {
        Assert.False(Base32.TryDecode(input, out _));
    }

    [Fact]
    public void EncodeThenDecode_RoundTrips()
    {
        var data = System.Security.Cryptography.RandomNumberGenerator.GetBytes(37);

        Assert.True(Base32.TryDecode(Base32.Encode(data), out var decoded));
        Assert.Equal(data, decoded);
    }
}
