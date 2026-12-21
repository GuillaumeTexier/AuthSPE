using AuthSPE.Api.Auth.Mfa;

namespace AuthSPE.Api.Tests;

public sealed class RecoveryCodesTests
{
    [Fact]
    public void Generate_ReturnsTenDistinctCodesOf80Bits()
    {
        var codes = RecoveryCodes.Generate();

        Assert.Equal(10, codes.Count);
        Assert.Equal(codes.Count, codes.Distinct(StringComparer.Ordinal).Count());
        Assert.All(codes, code => Assert.Matches("^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$", code));
    }

    [Theory]
    [InlineData("abcd-efgh-ijkl-mnop")]
    [InlineData("ABCD EFGH IJKL MNOP")]
    [InlineData("ABCDEFGHIJKLMNOP")]
    [InlineData(" abcd-EFGH ijkl-mnop ")]
    public void Hash_IgnoresCaseSpacesAndDashes(string typed)
    {
        Assert.Equal(RecoveryCodes.Hash("ABCD-EFGH-IJKL-MNOP"), RecoveryCodes.Hash(typed));
    }

    [Fact]
    public void Hash_DiffersForDifferentCodes()
    {
        Assert.NotEqual(RecoveryCodes.Hash("ABCD-EFGH-IJKL-MNOP"), RecoveryCodes.Hash("ABCD-EFGH-IJKL-MNOQ"));
    }
}
