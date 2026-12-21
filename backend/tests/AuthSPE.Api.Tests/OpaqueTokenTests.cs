using AuthSPE.Api.Auth;

namespace AuthSPE.Api.Tests;

public sealed class OpaqueTokenTests
{
    [Fact]
    public void Generate_ReturnsDistinctBase64UrlTokensOf256Bits()
    {
        var tokens = Enumerable.Range(0, 100).Select(_ => OpaqueToken.Generate()).ToList();

        Assert.Equal(tokens.Count, tokens.Distinct(StringComparer.Ordinal).Count());
        Assert.All(tokens, token =>
        {
            Assert.Equal(43, token.Length);
            Assert.Matches("^[A-Za-z0-9_-]+$", token);
        });
    }

    [Fact]
    public void Hash_IsStableLowercaseHexSha256()
    {
        // SHA-256("abc"), FIPS 180-2 test vector.
        Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", OpaqueToken.Hash("abc"));

        var token = OpaqueToken.Generate();
        Assert.Equal(OpaqueToken.Hash(token), OpaqueToken.Hash(token));
        Assert.Matches("^[0-9a-f]{64}$", OpaqueToken.Hash(token));
    }
}
