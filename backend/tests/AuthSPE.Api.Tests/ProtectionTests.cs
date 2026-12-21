using System.Net;
using AuthSPE.Api.Auth.Protection;
using AuthSPE.Api.Services;

namespace AuthSPE.Api.Tests;

public sealed class ProtectionTests
{
    [Theory]
    [InlineData(1, 0)]
    [InlineData(4, 0)]
    [InlineData(5, 60)]
    [InlineData(6, 300)]
    [InlineData(7, 900)]
    [InlineData(50, 900)]
    public void LockFor_FreeAttemptsThenIncreasingDelaysUpToTheCeiling(int failedCount, int expectedSeconds)
    {
        var options = new ProtectionOptions();

        Assert.Equal(TimeSpan.FromSeconds(expectedSeconds), options.LockFor(failedCount));
    }

    [Fact]
    public void DefaultOptions_AreValid_AndDecreasingDelaysAreNot()
    {
        Assert.True(new ProtectionOptions().IsValid());
        Assert.False(new ProtectionOptions { LockoutSecondDelaySeconds = 30 }.IsValid());
        Assert.False(new ProtectionOptions { GlobalPermitPerMinute = 0 }.IsValid());
    }

    [Fact]
    public void ThrottleKey_IgnoresCaseAndSurroundingSpaces_AndIsHashed()
    {
        var key = LoginProtectionService.KeyFor("Jean.Dupont@Example.org");

        Assert.Equal(key, LoginProtectionService.KeyFor("  jean.dupont@example.org "));
        Assert.NotEqual(key, LoginProtectionService.KeyFor("jean.dupond@example.org"));
        Assert.Matches("^[0-9a-f]{64}$", key);
        Assert.DoesNotContain("dupont", key);
    }

    [Theory]
    [InlineData(10, "quelques secondes")]
    [InlineData(60, "1 minute")]
    [InlineData(61, "2 minutes")]
    [InlineData(900, "15 minutes")]
    public void Delay_IsRoundedUpToTheMinute(int seconds, string expected)
    {
        Assert.Equal(expected, ProtectionMessages.Delay(TimeSpan.FromSeconds(seconds)));
    }

    [Fact]
    public void ReverseProxy_EmptyByDefault_TrustsNobody()
    {
        Assert.False(new ReverseProxyOptions().IsEnabled);
        Assert.False(new ReverseProxyOptions { KnownProxies = " ", KnownNetworks = "" }.IsEnabled);
    }

    [Fact]
    public void ReverseProxy_ParsesAddressesAndCidrLists()
    {
        var options = new ReverseProxyOptions
        {
            KnownProxies = "10.0.0.5, ::1",
            KnownNetworks = "172.16.0.0/12,fd00::/8"
        };

        Assert.True(options.IsEnabled);
        Assert.Equal([IPAddress.Parse("10.0.0.5"), IPAddress.IPv6Loopback], options.ParseProxies());
        var networks = options.ParseNetworks();
        Assert.Equal(2, networks.Count);
        Assert.True(networks[0].Contains(IPAddress.Parse("172.18.0.1")));
        Assert.False(networks[0].Contains(IPAddress.Parse("192.168.1.1")));
    }

    [Theory]
    [InlineData("10.0.0", null)]
    [InlineData(null, "172.16.0.0")]
    [InlineData(null, "proxy.local/24")]
    [InlineData(null, "10.0/8")]
    public void ReverseProxy_InvalidEntry_FailsLoudly(string? proxies, string? networks)
    {
        var options = new ReverseProxyOptions { KnownProxies = proxies, KnownNetworks = networks };

        Assert.Throws<InvalidOperationException>(() => options.IsEnabled);
    }

    [Fact]
    public async Task PasswordHashGate_RefusesWhenSlotsAndQueueAreFull()
    {
        using var gate = new PasswordHashGate(concurrency: 1, queueLimit: 0);
        using var release = new ManualResetEventSlim();
        using var started = new ManualResetEventSlim();

        var busy = Task.Run(() => gate.RunAsync(() =>
        {
            started.Set();
            release.Wait();
            return true;
        }, CancellationToken.None));
        started.Wait();

        await Assert.ThrowsAsync<ServerBusyException>(() => gate.RunAsync(() => true, CancellationToken.None));

        release.Set();
        Assert.True(await busy);
        Assert.True(await gate.RunAsync(() => true, CancellationToken.None));
    }

    [Fact]
    public async Task PasswordHasher_NullHashIsAlwaysFalse_RealHashStillWorks()
    {
        using var gate = new PasswordHashGate(concurrency: 2, queueLimit: 10);
        var hasher = new PasswordHasher(gate);
        var hash = hasher.Hash("correct horse");

        Assert.True(await hasher.VerifyAsync(hash, "correct horse", CancellationToken.None));
        Assert.False(await hasher.VerifyAsync(hash, "wrong", CancellationToken.None));
        Assert.False(await hasher.VerifyAsync(null, "correct horse", CancellationToken.None));
        Assert.False(await hasher.VerifyAsync(null, "", CancellationToken.None));
    }
}
