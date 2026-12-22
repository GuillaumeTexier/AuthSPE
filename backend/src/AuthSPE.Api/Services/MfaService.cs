using AuthSPE.Api.Auth;
using AuthSPE.Api.Auth.Mfa;
using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Models.Entities;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.Extensions.Options;
using Npgsql;
using QRCoder;

namespace AuthSPE.Api.Services;

/// <summary>A refused MFA operation; the message is shown to the user as is.</summary>
public sealed class MfaException(string message) : Exception(message);

public enum MfaLoginStatus
{
    Success,

    /// <summary>Wrong code or assertion: the attempt was counted.</summary>
    Invalid,

    /// <summary>No pending login (never started, expired, too many failures or already used).</summary>
    Expired,

    /// <summary>The account is locked after too many failures: nothing was checked or counted.</summary>
    Locked
}

public sealed record MfaLoginOutcome(
    MfaLoginStatus Status, Guid UserGuid = default, bool IsPersistent = false, TimeSpan RetryAfter = default);

/// <summary>Second factors: TOTP, WebAuthn and recovery codes, for enrollment and for login.</summary>
public sealed class MfaService(
    IMfaRepository repository,
    MfaSecretProtector secretProtector,
    IFido2 fido2,
    IOptions<MfaOptions> options,
    TimeProvider timeProvider,
    LoginProtectionService loginProtection)
{
    public const string MethodTotp = "totp";
    public const string MethodWebAuthn = "webauthn";
    public const string MethodRecovery = "recovery";

    /// <summary>SQLSTATE raised by sp_user_totp_set_pending.</summary>
    private const string TotpAlreadyEnabledError = "AS011";

    private readonly MfaOptions _options = options.Value;

    public Task<MfaStatusEntity?> GetStatusAsync(Guid userGuid, CancellationToken cancellationToken) =>
        repository.GetStatusAsync(userGuid, cancellationToken);

    public Task<IReadOnlyList<WebAuthnCredentialEntity>> ListWebAuthnCredentialsAsync(Guid userGuid, CancellationToken cancellationToken) =>
        repository.ListWebAuthnCredentialsAsync(userGuid, cancellationToken);

    /// <summary>Second factors offered at login, in display order.</summary>
    public static IReadOnlyList<string> AvailableMethods(MfaStatusEntity status)
    {
        var methods = new List<string>();
        if (status.TotpEnabled)
        {
            methods.Add(MethodTotp);
        }

        if (status.WebAuthnCredentialCount > 0)
        {
            methods.Add(MethodWebAuthn);
        }

        if (status.RecoveryCodesRemaining > 0)
        {
            methods.Add(MethodRecovery);
        }

        return methods;
    }

    // ---------------------------------------------------------------------------------------------
    // Enrollment (account page)
    // ---------------------------------------------------------------------------------------------

    /// <summary>Starts (or restarts) TOTP setup with a fresh secret, unconfirmed until <see cref="ConfirmTotpAsync"/>.</summary>
    public async Task<(string Secret, string OtpAuthUri, string QrCodeDataUri)> BeginTotpSetupAsync(
        Guid userGuid, string email, CancellationToken cancellationToken)
    {
        var secret = Totp.GenerateSecret();
        try
        {
            await repository.SetPendingTotpAsync(userGuid, secretProtector.Protect(secret), cancellationToken);
        }
        catch (PostgresException e) when (e.SqlState == TotpAlreadyEnabledError)
        {
            throw new MfaException("L'application d'authentification est déjà activée. Désactivez-la d'abord pour en configurer une autre.");
        }

        var uri = Totp.BuildUri(_options.TotpIssuer, email, secret);
        return (Base32.Encode(secret), uri, ToQrCodeDataUri(uri));
    }

    /// <summary>Confirms TOTP setup with a first code. Returns recovery codes when it is the user's first second factor.</summary>
    public async Task<IReadOnlyList<string>?> ConfirmTotpAsync(Guid userGuid, string code, CancellationToken cancellationToken)
    {
        var totp = await repository.GetTotpForAuthAsync(userGuid, cancellationToken);
        if (totp is null || totp.IsConfirmed)
        {
            throw new MfaException("Aucune configuration en attente : recommencez la mise en place.");
        }

        if (!Totp.TryVerify(secretProtector.Unprotect(totp.SecretEncrypted), code, timeProvider.GetUtcNow(), out var step))
        {
            throw new MfaException("Code incorrect. Vérifiez l'heure de votre téléphone et réessayez.");
        }

        var wasEnabled = (await repository.GetStatusAsync(userGuid, cancellationToken))?.IsEnabled == true;
        if (!await repository.ConfirmTotpAsync(userGuid, step, cancellationToken))
        {
            throw new MfaException("Aucune configuration en attente : recommencez la mise en place.");
        }

        return wasEnabled ? null : await IssueRecoveryCodesAsync(userGuid, cancellationToken);
    }

    public async Task DisableTotpAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        await repository.DeleteTotpAsync(userGuid, cancellationToken);
        await DropRecoveryCodesIfNoMethodLeftAsync(userGuid, cancellationToken);
    }

    /// <summary>WebAuthn creation options for the browser; the challenge is kept for <see cref="CompleteWebAuthnRegistrationAsync"/>.</summary>
    public async Task<CredentialCreateOptions> BeginWebAuthnRegistrationAsync(
        Guid userGuid, string email, string displayName, CancellationToken cancellationToken)
    {
        var existing = await repository.ListWebAuthnCredentialsAsync(userGuid, cancellationToken);

        var createOptions = fido2.RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User { Id = userGuid.ToByteArray(), Name = email, DisplayName = displayName },
            ExcludeCredentials = existing.Select(c => new PublicKeyCredentialDescriptor(c.CredentialId)).ToList(),
            AuthenticatorSelection = new AuthenticatorSelection
            {
                ResidentKey = ResidentKeyRequirement.Discouraged,
                UserVerification = UserVerificationRequirement.Preferred
            },
            AttestationPreference = AttestationConveyancePreference.None
        });

        await repository.SetRegistrationChallengeAsync(
            userGuid, createOptions.ToJson(), _options.RegistrationLifetimeSeconds, cancellationToken);
        return createOptions;
    }

    /// <summary>Checks the browser's attestation and stores the key. Returns recovery codes when it is the first second factor.</summary>
    public async Task<IReadOnlyList<string>?> CompleteWebAuthnRegistrationAsync(
        Guid userGuid, string name, AuthenticatorAttestationRawResponse attestation, CancellationToken cancellationToken)
    {
        var trimmedName = name?.Trim() ?? string.Empty;
        if (trimmedName.Length is 0 or > 100)
        {
            throw new MfaException("Donnez un nom à la clé (100 caractères au plus).");
        }

        var optionsJson = await repository.TakeRegistrationChallengeAsync(userGuid, cancellationToken)
            ?? throw new MfaException("Demande d'enregistrement expirée : recommencez.");

        RegisteredPublicKeyCredential credential;
        try
        {
            credential = await fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
            {
                AttestationResponse = attestation,
                OriginalOptions = CredentialCreateOptions.FromJson(optionsJson),
                IsCredentialIdUniqueToUserCallback = async (args, ct) =>
                    await repository.GetWebAuthnCredentialAsync(args.CredentialId, ct) is null
            }, cancellationToken);
        }
        catch (Fido2VerificationException)
        {
            throw new MfaException("La clé n'a pas pu être vérifiée. Recommencez.");
        }

        var wasEnabled = (await repository.GetStatusAsync(userGuid, cancellationToken))?.IsEnabled == true;
        await repository.CreateWebAuthnCredentialAsync(
            userGuid, credential.Id, credential.PublicKey, credential.SignCount, credential.AaGuid, trimmedName, cancellationToken);

        return wasEnabled ? null : await IssueRecoveryCodesAsync(userGuid, cancellationToken);
    }

    public async Task<bool> DeleteWebAuthnCredentialAsync(Guid userGuid, Guid credentialGuid, CancellationToken cancellationToken)
    {
        var deleted = await repository.DeleteWebAuthnCredentialAsync(userGuid, credentialGuid, cancellationToken);
        await DropRecoveryCodesIfNoMethodLeftAsync(userGuid, cancellationToken);
        return deleted;
    }

    /// <summary>Replaces the recovery codes (the old ones stop working). Only while MFA is enabled.</summary>
    public async Task<IReadOnlyList<string>> RegenerateRecoveryCodesAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        if ((await repository.GetStatusAsync(userGuid, cancellationToken))?.IsEnabled != true)
        {
            throw new MfaException("Activez d'abord une application d'authentification ou une clé de sécurité.");
        }

        return await IssueRecoveryCodesAsync(userGuid, cancellationToken);
    }

    /// <summary>Administrator reset: removes every second factor of the user.</summary>
    public Task ResetAsync(Guid userGuid, CancellationToken cancellationToken) =>
        repository.ResetAsync(userGuid, cancellationToken);

    // ---------------------------------------------------------------------------------------------
    // Login, second step
    // ---------------------------------------------------------------------------------------------

    /// <summary>Opens a pending login after a correct password; returns the token for the MFA cookie.</summary>
    public async Task<string> BeginLoginAsync(Guid userGuid, bool isPersistent, CancellationToken cancellationToken)
    {
        var token = OpaqueToken.Generate();
        await repository.CreateLoginChallengeAsync(
            OpaqueToken.Hash(token), userGuid, isPersistent, _options.LoginChallengeLifetimeSeconds, cancellationToken);
        return token;
    }

    public async Task<MfaLoginOutcome> VerifyTotpLoginAsync(string? token, string? code, CancellationToken cancellationToken)
    {
        var (tokenHash, challenge) = await GetLoginChallengeAsync(token, cancellationToken);
        if (challenge is null)
        {
            return new MfaLoginOutcome(MfaLoginStatus.Expired);
        }

        if (await loginProtection.GetLockAsync(challenge.Email, cancellationToken) is { } retryAfter)
        {
            return new MfaLoginOutcome(MfaLoginStatus.Locked, RetryAfter: retryAfter);
        }

        var totp = await repository.GetTotpForAuthAsync(challenge.UserGuid, cancellationToken);
        var valid = totp is { IsConfirmed: true }
            && Totp.TryVerify(secretProtector.Unprotect(totp.SecretEncrypted), code, timeProvider.GetUtcNow(), out var step)
            && await repository.UseTotpStepAsync(challenge.UserGuid, step, cancellationToken);

        return await CompleteAsync(tokenHash, challenge, valid, cancellationToken);
    }

    public async Task<MfaLoginOutcome> VerifyRecoveryLoginAsync(string? token, string? code, CancellationToken cancellationToken)
    {
        var (tokenHash, challenge) = await GetLoginChallengeAsync(token, cancellationToken);
        if (challenge is null)
        {
            return new MfaLoginOutcome(MfaLoginStatus.Expired);
        }

        if (await loginProtection.GetLockAsync(challenge.Email, cancellationToken) is { } retryAfter)
        {
            return new MfaLoginOutcome(MfaLoginStatus.Locked, RetryAfter: retryAfter);
        }

        var valid = !string.IsNullOrWhiteSpace(code)
            && await repository.UseRecoveryCodeAsync(challenge.UserGuid, RecoveryCodes.Hash(code), cancellationToken);

        return await CompleteAsync(tokenHash, challenge, valid, cancellationToken);
    }

    /// <summary>Assertion options limited to the user's keys; null when there is no pending login.</summary>
    public async Task<AssertionOptions?> GetWebAuthnLoginOptionsAsync(string? token, CancellationToken cancellationToken)
    {
        var (tokenHash, challenge) = await GetLoginChallengeAsync(token, cancellationToken);
        if (challenge is null)
        {
            return null;
        }

        var credentials = await repository.ListWebAuthnCredentialsAsync(challenge.UserGuid, cancellationToken);
        var assertionOptions = fido2.GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = credentials.Select(c => new PublicKeyCredentialDescriptor(c.CredentialId)).ToList(),
            UserVerification = UserVerificationRequirement.Preferred
        });

        await repository.SetLoginChallengeOptionsAsync(tokenHash, assertionOptions.ToJson(), cancellationToken);
        return assertionOptions;
    }

    public async Task<MfaLoginOutcome> VerifyWebAuthnLoginAsync(
        string? token, AuthenticatorAssertionRawResponse assertion, CancellationToken cancellationToken)
    {
        var (tokenHash, challenge) = await GetLoginChallengeAsync(token, cancellationToken);
        if (challenge is null)
        {
            return new MfaLoginOutcome(MfaLoginStatus.Expired);
        }

        if (await loginProtection.GetLockAsync(challenge.Email, cancellationToken) is { } retryAfter)
        {
            return new MfaLoginOutcome(MfaLoginStatus.Locked, RetryAfter: retryAfter);
        }

        var valid = false;
        var stored = challenge.OptionsJson is null || assertion.RawId is null
            ? null
            : await repository.GetWebAuthnCredentialAsync(assertion.RawId, cancellationToken);

        // The key must belong to the user whose password was just checked.
        if (stored is not null && stored.UserGuid == challenge.UserGuid)
        {
            try
            {
                var result = await fido2.MakeAssertionAsync(new MakeAssertionParams
                {
                    AssertionResponse = assertion,
                    OriginalOptions = AssertionOptions.FromJson(challenge.OptionsJson!),
                    StoredPublicKey = stored.PublicKey,
                    StoredSignatureCounter = (uint)stored.SignCount,
                    IsUserHandleOwnerOfCredentialIdCallback = (args, _) =>
                        Task.FromResult(args.UserHandle is null
                            || (args.UserHandle.Length == 16 && new Guid(args.UserHandle) == challenge.UserGuid))
                }, cancellationToken);

                await repository.RecordWebAuthnUseAsync(assertion.RawId!, result.SignCount, cancellationToken);
                valid = true;
            }
            catch (Fido2VerificationException)
            {
                valid = false;
            }
        }

        return await CompleteAsync(tokenHash, challenge, valid, cancellationToken);
    }

    // ---------------------------------------------------------------------------------------------

    private async Task<(string TokenHash, MfaLoginChallengeEntity? Challenge)> GetLoginChallengeAsync(
        string? token, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(token))
        {
            return (string.Empty, null);
        }

        var tokenHash = OpaqueToken.Hash(token);
        return (tokenHash, await repository.GetLoginChallengeAsync(tokenHash, _options.MaxAttempts, cancellationToken));
    }

    private async Task<MfaLoginOutcome> CompleteAsync(
        string tokenHash, MfaLoginChallengeEntity challenge, bool valid, CancellationToken cancellationToken)
    {
        if (!valid)
        {
            // Counted twice: against this pending login (MaxAttempts) and against the account, so
            // that starting new pending logins does not give a fresh set of guesses.
            await repository.RegisterLoginChallengeFailureAsync(tokenHash, cancellationToken);
            await loginProtection.RegisterFailureAsync(challenge.Email, cancellationToken);
            return new MfaLoginOutcome(MfaLoginStatus.Invalid);
        }

        // Single use, even when two correct answers race.
        if (!await repository.ConsumeLoginChallengeAsync(tokenHash, cancellationToken))
        {
            return new MfaLoginOutcome(MfaLoginStatus.Expired);
        }

        await loginProtection.ResetAsync(challenge.Email, cancellationToken);
        return new MfaLoginOutcome(MfaLoginStatus.Success, challenge.UserGuid, challenge.IsPersistent);
    }

    private async Task<IReadOnlyList<string>> IssueRecoveryCodesAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        var codes = RecoveryCodes.Generate();
        await repository.ReplaceRecoveryCodesAsync(userGuid, codes.Select(RecoveryCodes.Hash), cancellationToken);
        return codes;
    }

    private async Task DropRecoveryCodesIfNoMethodLeftAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        if ((await repository.GetStatusAsync(userGuid, cancellationToken))?.IsEnabled == false)
        {
            await repository.ReplaceRecoveryCodesAsync(userGuid, [], cancellationToken);
        }
    }

    private static string ToQrCodeDataUri(string text)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(text, QRCodeGenerator.ECCLevel.M);
        var png = new PngByteQRCode(data).GetGraphic(5);
        return "data:image/png;base64," + Convert.ToBase64String(png);
    }
}
