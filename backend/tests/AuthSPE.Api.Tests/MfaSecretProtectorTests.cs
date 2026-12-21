using System.Security.Cryptography;
using AuthSPE.Api.Auth.Mfa;

namespace AuthSPE.Api.Tests;

public sealed class MfaSecretProtectorTests
{
    private static MfaSecretProtector NewProtector() =>
        new(RandomNumberGenerator.GetBytes(MfaSecretProtector.KeySizeBytes));

    [Fact]
    public void ProtectThenUnprotect_RoundTrips_AndHidesThePlaintext()
    {
        var protector = NewProtector();
        var secret = RandomNumberGenerator.GetBytes(20);

        var protectedData = protector.Protect(secret);

        Assert.Equal(12 + 16 + secret.Length, protectedData.Length);
        Assert.DoesNotContain(Convert.ToHexString(secret), Convert.ToHexString(protectedData));
        Assert.Equal(secret, protector.Unprotect(protectedData));
    }

    [Fact]
    public void Protect_UsesAFreshNonceEachTime()
    {
        var protector = NewProtector();
        var secret = RandomNumberGenerator.GetBytes(20);

        Assert.NotEqual(protector.Protect(secret), protector.Protect(secret));
    }

    [Fact]
    public void Unprotect_RejectsAlteredData()
    {
        var protector = NewProtector();
        var protectedData = protector.Protect(RandomNumberGenerator.GetBytes(20));
        protectedData[^1] ^= 0x01;

        Assert.ThrowsAny<CryptographicException>(() => protector.Unprotect(protectedData));
    }

    [Fact]
    public void Unprotect_RejectsAnotherKey()
    {
        var protectedData = NewProtector().Protect(RandomNumberGenerator.GetBytes(20));

        Assert.ThrowsAny<CryptographicException>(() => NewProtector().Unprotect(protectedData));
    }

    [Fact]
    public void Constructor_RejectsKeysOfTheWrongSize()
    {
        Assert.Throws<ArgumentException>(() => new MfaSecretProtector(new byte[16]));
    }

    [Fact]
    public void LoadOrCreate_CreatesTheKeyInDevelopmentOnly_ThenReloadsIt()
    {
        var path = Path.Combine(Path.GetTempPath(), $"authspe-mfa-{Guid.NewGuid():N}", "mfa.key");
        try
        {
            Assert.Throws<InvalidOperationException>(() => MfaSecretProtector.LoadOrCreate(path, createIfMissing: false));

            var created = MfaSecretProtector.LoadOrCreate(path, createIfMissing: true);
            var protectedData = created.Protect([1, 2, 3]);

            Assert.Equal(MfaSecretProtector.KeySizeBytes, new FileInfo(path).Length);
            Assert.Equal([1, 2, 3], MfaSecretProtector.LoadOrCreate(path, createIfMissing: false).Unprotect(protectedData));
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }
    }
}
