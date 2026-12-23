using AuthSPE.Api.Auth;
using AuthSPE.Api.Auth.PasswordReset;
using AuthSPE.Api.Auth.Protection;
using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Mail;
using AuthSPE.Api.Models.Entities;
using AuthSPE.Api.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Tests;

public sealed class PasswordResetTests
{
    private const string GoodPassword = "un mot de passe long";

    [Theory]
    [InlineData(0, false)]
    [InlineData(11, false)]
    [InlineData(12, true)]
    [InlineData(128, true)]
    [InlineData(129, false)]
    public void PasswordPolicy_ChecksTheLength(int length, bool accepted)
    {
        Assert.Equal(accepted, PasswordPolicy.Check(new string('a', length)) is null);
    }

    [Fact]
    public void PasswordPolicy_RefusesNull() => Assert.NotNull(PasswordPolicy.Check(null));

    [Fact]
    public void MailOptions_NoHost_IsValidAndDisabled()
    {
        var options = new MailOptions();

        Assert.True(options.IsValid());
        Assert.False(options.IsEnabled);
    }

    [Theory]
    [InlineData("a@b.fr", "user", "secret", MailSecurity.SslOnConnect, true)]
    [InlineData("a@b.fr", "", "", MailSecurity.None, true)]
    [InlineData("", "user", "secret", MailSecurity.SslOnConnect, false)]
    [InlineData("a@b.fr", "user", "", MailSecurity.StartTls, false)]
    [InlineData("a@b.fr", "user", "secret", MailSecurity.None, false)]
    public void MailOptions_RequireASender_AndNeverCredentialsInClearText(
        string from, string userName, string password, MailSecurity security, bool expected)
    {
        var options = new MailOptions
        {
            Host = "smtp.example.org", FromAddress = from, UserName = userName, Password = password, Security = security
        };

        Assert.Equal(expected, options.IsValid());
    }

    [Fact]
    public void ResetLink_HasTheTokenInTheFragment_AndEncodesTheNameInHtmlOnly()
    {
        var url = PasswordResetEmails.ResetUrl("https://auth.example.org/", "abc_-1");
        var mail = PasswordResetEmails.ResetLinks("a@b.fr", [new AccountResetLink("<b>Zoé</b>", "zoe.martin", url)], 30);

        Assert.Equal("https://auth.example.org/pages/reset-password.html#token=abc_-1", url);
        Assert.Contains(url, mail.TextBody);
        Assert.Contains($"href=\"{url}\"", mail.HtmlBody);
        Assert.Contains("30 minutes", mail.TextBody);
        Assert.Contains("zoe.martin", mail.TextBody);
        Assert.Contains("zoe.martin", mail.HtmlBody);
        Assert.Contains("<b>Zoé</b>", mail.TextBody);
        Assert.DoesNotContain("<b>", mail.HtmlBody);
    }

    [Theory]
    [InlineData(" JEAN@example.org ")]
    [InlineData(" Jean.Dupont ")]
    public async Task PrepareLink_StoresOnlyTheHash_AndWritesToTheStoredAddress(string identifier)
    {
        var context = new Context();

        var mail = await context.Service.PrepareLinksAsync(identifier, CancellationToken.None);

        Assert.NotNull(mail);
        Assert.Equal("jean@example.org", mail.ToAddress);
        var token = mail.TextBody.Split("#token=")[1].Split('\n')[0].Trim();
        Assert.Equal(OpaqueToken.Hash(token), Assert.Single(context.Resets.CreatedHashes));
    }

    [Fact]
    public async Task PrepareLink_SharedAddress_OneMessageWithOneLinkPerAccount()
    {
        var context = new Context();
        var child = context.Users.AddChild();

        var mail = await context.Service.PrepareLinksAsync("jean@example.org", CancellationToken.None);

        Assert.NotNull(mail);
        Assert.Contains("jean.dupont", mail.TextBody);
        Assert.Contains("lea.dupont", mail.TextBody);
        Assert.Equal(3, mail.TextBody.Split("#token=").Length);
        Assert.Equal(2, context.Resets.CreatedHashes.Distinct().Count());

        // The child already got its share: only the parent's link is sent.
        context.Resets.OverQuota.Add(child.UserGuid);
        mail = await context.Service.PrepareLinksAsync("jean@example.org", CancellationToken.None);
        Assert.NotNull(mail);
        Assert.DoesNotContain("lea.dupont", mail.TextBody);
    }

    [Fact]
    public async Task PrepareLink_ByLogin_LeavesTheRestOfTheFamilyOut()
    {
        var context = new Context();
        context.Users.AddChild();

        var mail = await context.Service.PrepareLinksAsync("lea.dupont", CancellationToken.None);

        Assert.NotNull(mail);
        Assert.Contains("lea.dupont", mail.TextBody);
        Assert.DoesNotContain("jean.dupont", mail.TextBody);
    }

    [Fact]
    public async Task PrepareLink_UnknownInactiveOrOverQuota_SendsNothing()
    {
        var context = new Context();
        Assert.Null(await context.Service.PrepareLinksAsync("inconnu@example.org", CancellationToken.None));

        context.Users.User.IsActive = false;
        Assert.Null(await context.Service.PrepareLinksAsync("jean@example.org", CancellationToken.None));
        Assert.Null(await context.Service.PrepareLinksAsync("jean.dupont", CancellationToken.None));
        Assert.Empty(context.Resets.CreatedHashes);

        context.Users.User.IsActive = true;
        context.Resets.AcceptCreate = false;
        Assert.Null(await context.Service.PrepareLinksAsync("jean@example.org", CancellationToken.None));
    }

    [Fact]
    public void Request_IsRefusedOnlyWhenEmailsCannotBeSent()
    {
        Assert.True(new Context().Service.TryRequest("inconnu@example.org"));
        Assert.False(new Context(mailHost: "").Service.TryRequest("jean@example.org"));

        var full = new Context();
        for (var i = 0; i < PasswordResetQueue.Capacity; i++)
        {
            Assert.True(full.Service.TryRequest("jean@example.org"));
        }

        Assert.False(full.Service.TryRequest("jean@example.org"));
    }

    [Fact]
    public async Task Complete_InvalidLink_NeverHashesThePassword()
    {
        var context = new Context();
        context.Resets.Valid = false;

        Assert.False(await context.Service.CompleteAsync("token", GoodPassword, CancellationToken.None));
        Assert.Equal(0, context.Hasher.HashCount);
    }

    [Fact]
    public async Task Complete_LinkUsedInTheMeantime_ChangesNothing()
    {
        var context = new Context();
        context.Resets.Completed = null;

        Assert.False(await context.Service.CompleteAsync("token", GoodPassword, CancellationToken.None));
        Assert.Empty(context.Throttle.ResetKeys);
    }

    [Theory]
    [InlineData(false, 1)]
    [InlineData(true, 0)]
    public async Task Complete_LiftsTheLoginLock_OnlyWithoutSecondFactor(bool mfaEnabled, int expectedResets)
    {
        var context = new Context();
        context.Resets.Completed = new PasswordResetUser(Guid.NewGuid(), "Jean", "jean@example.org", "jean.dupont", mfaEnabled);

        Assert.True(await context.Service.CompleteAsync("token", GoodPassword, CancellationToken.None));
        Assert.Equal(expectedResets, context.Throttle.ResetKeys.Count);
        Assert.All(context.Throttle.ResetKeys, key => Assert.Equal(LoginProtectionService.KeyFor("jean.dupont"), key));
    }

    [Fact]
    public async Task SendLink_TellsTheAdministratorWhatHappened()
    {
        var context = new Context();
        var guid = context.Users.User.UserGuid;

        Assert.Equal(ResetLinkOutcome.Queued, await context.Service.SendLinkAsync(guid, CancellationToken.None));
        Assert.Equal(ResetLinkOutcome.UnknownUser, await context.Service.SendLinkAsync(Guid.NewGuid(), CancellationToken.None));

        context.Resets.AcceptCreate = false;
        Assert.Equal(ResetLinkOutcome.TooManyLinks, await context.Service.SendLinkAsync(guid, CancellationToken.None));

        context.Users.User.IsActive = false;
        Assert.Equal(ResetLinkOutcome.InactiveUser, await context.Service.SendLinkAsync(guid, CancellationToken.None));

        Assert.Equal(ResetLinkOutcome.Unavailable, await new Context(mailHost: "").Service.SendLinkAsync(guid, CancellationToken.None));
    }

    private sealed class Context
    {
        public FakeResets Resets { get; } = new();
        public FakeUsers Users { get; } = new();
        public FakeHasher Hasher { get; } = new();
        public FakeThrottle Throttle { get; } = new();
        public PasswordResetService Service { get; }

        public Context(string mailHost = "smtp.example.org")
        {
            Service = new PasswordResetService(
                Resets,
                Users,
                Hasher,
                new LoginProtectionService(Throttle, Options.Create(new ProtectionOptions()), NullLogger<LoginProtectionService>.Instance),
                new PasswordResetQueue(),
                Options.Create(new PasswordResetOptions()),
                Options.Create(new MailOptions { Host = mailHost, FromAddress = "a@b.fr" }),
                Options.Create(new JwtOptions { Issuer = "https://auth.example.org" }));
        }
    }

    private sealed class FakeResets : IPasswordResetRepository
    {
        public bool AcceptCreate { get; set; } = true;
        public bool Valid { get; set; } = true;
        public HashSet<Guid> OverQuota { get; } = [];
        public List<string> CreatedHashes { get; } = [];
        public PasswordResetUser? Completed { get; set; } = new(Guid.NewGuid(), "Jean", "jean@example.org", "jean.dupont", false);

        public Task<bool> CreateAsync(Guid userGuid, string tokenHash, int lifetimeSeconds, int maxPerHour, CancellationToken cancellationToken)
        {
            var accepted = AcceptCreate && !OverQuota.Contains(userGuid);
            if (accepted)
            {
                CreatedHashes.Add(tokenHash);
            }

            return Task.FromResult(accepted);
        }

        public Task<bool> IsValidAsync(string tokenHash, CancellationToken cancellationToken) => Task.FromResult(Valid);

        public Task<PasswordResetUser?> CompleteAsync(string tokenHash, string passwordHash, string passwordAlgorithm, CancellationToken cancellationToken) =>
            Task.FromResult(Completed);
    }

    private sealed class FakeHasher : IPasswordHasher
    {
        public int HashCount { get; private set; }

        public string Hash(string password)
        {
            HashCount++;
            return "hash";
        }

        public Task<bool> VerifyAsync(string? hash, string password, CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    private sealed class FakeThrottle : ILoginThrottleRepository
    {
        public List<string> ResetKeys { get; } = [];

        public Task ResetAsync(string throttleKey, CancellationToken cancellationToken)
        {
            ResetKeys.Add(throttleKey);
            return Task.CompletedTask;
        }

        public Task<int> GetLockSecondsAsync(string throttleKey, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<int> RegisterFailureAsync(string throttleKey, int resetAfterMinutes, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task LockAsync(string throttleKey, int lockSeconds, CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    /// <summary>jean.dupont, whose address can be shared with a child.</summary>
    private sealed class FakeUsers : IUserRepository
    {
        public UserEntity User { get; } = new()
        {
            UserGuid = Guid.NewGuid(), FirstName = "Jean", Login = "jean.dupont", Email = "jean@example.org", IsActive = true
        };

        private readonly List<UserEntity> _children = [];

        private IEnumerable<UserEntity> All => _children.Prepend(User);

        public UserEntity AddChild()
        {
            var child = new UserEntity
            {
                UserGuid = Guid.NewGuid(), FirstName = "Léa", Login = "lea.dupont", Email = User.Email, IsActive = true
            };
            _children.Add(child);
            return child;
        }

        public Task<UserEntity?> GetByGuidAsync(Guid userGuid, CancellationToken cancellationToken) =>
            Task.FromResult(All.FirstOrDefault(u => u.UserGuid == userGuid));

        public Task<UserAuthEntity?> GetByLoginForAuthAsync(string login, CancellationToken cancellationToken) =>
            Task.FromResult(All.Where(u => u.Login == login)
                .Select(u => new UserAuthEntity { UserGuid = u.UserGuid, Login = u.Login, IsActive = u.IsActive })
                .FirstOrDefault());

        public Task<IReadOnlyList<UserEntity>> ListActiveByEmailAsync(string email, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<UserEntity>>(
                All.Where(u => u.IsActive && string.Equals(email, u.Email, StringComparison.OrdinalIgnoreCase)).ToList());

        public Task<CreatedUser> CreateAsync(string firstName, string lastName, string? licenceNumber, string email, string? login, string passwordHash, string passwordAlgorithm, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task UpdateAsync(Guid userGuid, string firstName, string lastName, string? licenceNumber, string email, string? login, bool isActive, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task UpdateLoginAsync(Guid userGuid, string login, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task UpdatePasswordAsync(Guid userGuid, string passwordHash, string passwordAlgorithm, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task SetAdminAsync(Guid userGuid, bool isAdmin, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<IReadOnlyList<UserEntity>> SearchAsync(string? searchText, bool? isActive, int pageNumber, int pageSize, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task DeleteAsync(Guid userGuid, CancellationToken cancellationToken) => throw new NotSupportedException();
    }
}
