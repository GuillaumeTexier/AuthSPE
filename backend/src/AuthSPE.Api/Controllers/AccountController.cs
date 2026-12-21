using AuthSPE.Api.Auth;
using AuthSPE.Api.Auth.Protection;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthSPE.Api.Controllers;

/// <summary>
/// "Mon compte": the signed-in user manages their own second factors. Adding a factor needs only the
/// session; removing one, or replacing the recovery codes, also needs the current password.
/// </summary>
[ApiController]
[Authorize(Policy = AuthConstants.SessionPolicy)]
[Route("api/account/mfa")]
public sealed class AccountController(IUserService userService, MfaService mfaService) : ControllerBase
{
    [HttpGet]
    public async Task<ActionResult<AccountMfaResponse>> Get(CancellationToken cancellationToken)
    {
        if (CurrentUserGuid() is not { } userGuid)
        {
            return Unauthorized();
        }

        var status = await mfaService.GetStatusAsync(userGuid, cancellationToken);
        if (status is null)
        {
            return Unauthorized();
        }

        var credentials = await mfaService.ListWebAuthnCredentialsAsync(userGuid, cancellationToken);
        return Ok(new AccountMfaResponse(
            status.IsEnabled,
            status.TotpEnabled,
            status.RecoveryCodesRemaining,
            credentials.Select(c => new WebAuthnCredentialDto(c.CredentialGuid, c.Name, c.CreatedAtUtc, c.LastUsedAtUtc)).ToList()));
    }

    [HttpPost("totp/setup")]
    public async Task<ActionResult<TotpSetupResponse>> SetupTotp(CancellationToken cancellationToken)
    {
        var user = await CurrentUserAsync(cancellationToken);
        if (user is null)
        {
            return Unauthorized();
        }

        try
        {
            var (secret, uri, qrCode) = await mfaService.BeginTotpSetupAsync(user.UserGuid, user.Email, cancellationToken);
            return Ok(new TotpSetupResponse(secret, uri, qrCode));
        }
        catch (MfaException e)
        {
            return Problem(title: e.Message, statusCode: StatusCodes.Status409Conflict);
        }
    }

    [HttpPost("totp/confirm")]
    [EnableRateLimiting(AuthConstants.AuthRateLimitPolicy)]
    public async Task<ActionResult<MfaChangeResponse>> ConfirmTotp(TotpConfirmRequest request, CancellationToken cancellationToken)
    {
        if (CurrentUserGuid() is not { } userGuid)
        {
            return Unauthorized();
        }

        try
        {
            return Ok(new MfaChangeResponse(await mfaService.ConfirmTotpAsync(userGuid, request.Code, cancellationToken)));
        }
        catch (MfaException e)
        {
            return Problem(title: e.Message, statusCode: StatusCodes.Status400BadRequest);
        }
    }

    [HttpDelete("totp")]
    [EnableRateLimiting(AuthConstants.AuthRateLimitPolicy)]
    public async Task<IActionResult> DisableTotp(PasswordConfirmationRequest request, CancellationToken cancellationToken)
    {
        var (user, refusal) = await CurrentUserWithPasswordAsync(request.Password, cancellationToken);
        if (user is null)
        {
            return refusal!;
        }

        await mfaService.DisableTotpAsync(user.UserGuid, cancellationToken);
        return NoContent();
    }

    /// <summary>WebAuthn creation options (JSON as expected by navigator.credentials.create, binary fields in base64url).</summary>
    [HttpPost("webauthn/register/options")]
    public async Task<IActionResult> WebAuthnRegisterOptions(CancellationToken cancellationToken)
    {
        var user = await CurrentUserAsync(cancellationToken);
        if (user is null)
        {
            return Unauthorized();
        }

        var options = await mfaService.BeginWebAuthnRegistrationAsync(
            user.UserGuid, user.Email, $"{user.FirstName} {user.LastName}", cancellationToken);
        return Content(options.ToJson(), "application/json");
    }

    [HttpPost("webauthn/register")]
    public async Task<ActionResult<MfaChangeResponse>> WebAuthnRegister(WebAuthnRegisterRequest request, CancellationToken cancellationToken)
    {
        if (CurrentUserGuid() is not { } userGuid)
        {
            return Unauthorized();
        }

        try
        {
            var codes = await mfaService.CompleteWebAuthnRegistrationAsync(userGuid, request.Name, request.Attestation, cancellationToken);
            return Ok(new MfaChangeResponse(codes));
        }
        catch (MfaException e)
        {
            return Problem(title: e.Message, statusCode: StatusCodes.Status400BadRequest);
        }
    }

    [HttpDelete("webauthn/{credentialGuid:guid}")]
    [EnableRateLimiting(AuthConstants.AuthRateLimitPolicy)]
    public async Task<IActionResult> DeleteWebAuthn(Guid credentialGuid, PasswordConfirmationRequest request, CancellationToken cancellationToken)
    {
        var (user, refusal) = await CurrentUserWithPasswordAsync(request.Password, cancellationToken);
        if (user is null)
        {
            return refusal!;
        }

        return await mfaService.DeleteWebAuthnCredentialAsync(user.UserGuid, credentialGuid, cancellationToken)
            ? NoContent()
            : NotFound();
    }

    [HttpPost("recovery-codes")]
    [EnableRateLimiting(AuthConstants.AuthRateLimitPolicy)]
    public async Task<ActionResult<MfaChangeResponse>> RegenerateRecoveryCodes(PasswordConfirmationRequest request, CancellationToken cancellationToken)
    {
        var (user, refusal) = await CurrentUserWithPasswordAsync(request.Password, cancellationToken);
        if (user is null)
        {
            return refusal!;
        }

        try
        {
            return Ok(new MfaChangeResponse(await mfaService.RegenerateRecoveryCodesAsync(user.UserGuid, cancellationToken)));
        }
        catch (MfaException e)
        {
            return Problem(title: e.Message, statusCode: StatusCodes.Status400BadRequest);
        }
    }

    private Guid? CurrentUserGuid() =>
        Guid.TryParse(User.FindFirst(AuthConstants.Claims.Subject)?.Value, out var userGuid) ? userGuid : null;

    private async Task<UserDto?> CurrentUserAsync(CancellationToken cancellationToken) =>
        CurrentUserGuid() is { } userGuid ? await userService.GetByGuidAsync(userGuid, cancellationToken) : null;

    /// <summary>
    /// The signed-in user, only if <paramref name="password"/> is their current password; otherwise
    /// the response to send. Wrong passwords count against the account lock like at sign-in, so a
    /// stolen session cannot be used to guess the password.
    /// </summary>
    private async Task<(UserDto? User, ObjectResult? Refusal)> CurrentUserWithPasswordAsync(
        string? password, CancellationToken cancellationToken)
    {
        var user = await CurrentUserAsync(cancellationToken);
        if (user is null || string.IsNullOrEmpty(password))
        {
            return (null, WrongPassword());
        }

        var check = await userService.VerifyCredentialsAsync(user.Email, password, cancellationToken);
        if (check.Status == CredentialStatus.Locked)
        {
            Response.Headers.RetryAfter = ProtectionMessages.RetryAfterHeader(check.RetryAfter);
            return (null, Problem(title: LoginProtectionService.LockedMessage(check.RetryAfter), statusCode: StatusCodes.Status429TooManyRequests));
        }

        return check.User is { } verified && verified.UserGuid == user.UserGuid
            ? (user, null)
            : (null, WrongPassword());
    }

    // 400, not 401: the session is valid, only the confirmation failed (no redirection to the login page).
    private ObjectResult WrongPassword() =>
        Problem(title: "Mot de passe incorrect.", statusCode: StatusCodes.Status400BadRequest);
}
