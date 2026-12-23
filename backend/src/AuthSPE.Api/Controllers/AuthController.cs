using AuthSPE.Api.Auth;
using AuthSPE.Api.Auth.Mfa;
using AuthSPE.Api.Auth.Protection;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.OpenApi;
using AuthSPE.Api.Services;
using Fido2NetLib;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace AuthSPE.Api.Controllers;

/// <summary>
/// AuthSPE's own SSO session: the login page posts here, which opens a server-side session and sets
/// the HttpOnly session cookie used by the admin pages and by /oauth/authorize to know who is signed in.
/// When the user has MFA, the password only opens a pending login (MFA cookie): the session is
/// opened by one of the /mfa/* endpoints once the second factor is checked.
/// </summary>
[Tags(ApiTags.Login)]
[ApiController]
[Route("api/auth")]
public sealed class AuthController(
    IUserService userService,
    MfaService mfaService,
    SessionManager sessionManager,
    PasswordResetService passwordResetService,
    IOptions<MfaOptions> mfaOptions) : ControllerBase
{
    [EndpointSummary("Se connecter avec login et mot de passe")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [EndpointDescription("Sans MFA : ouvre la session SSO (cookie `__Host-authspe_session`). Avec MFA : `mfaRequired` vaut `true`, `mfaMethods` liste les méthodes possibles, et la connexion se termine par l'un des points d'entrée `/api/auth/mfa/*` (cookie de connexion en attente, 5 min).")]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [HttpPost("login")]
    [EnableRateLimiting(AuthConstants.AuthRateLimitPolicy)]
    public async Task<ActionResult<LoginResponse>> Login(LoginRequest request, CancellationToken cancellationToken)
    {
        var check = await userService.VerifyCredentialsAsync(request.Login, request.Password, cancellationToken);
        if (check.Status == CredentialStatus.Locked)
        {
            return AccountLocked(check.RetryAfter);
        }

        if (check.User is not { } user)
        {
            return Unauthorized();
        }

        var mfa = await mfaService.GetStatusAsync(user.UserGuid, cancellationToken);
        if (mfa is { IsEnabled: true })
        {
            var token = await mfaService.BeginLoginAsync(user.UserGuid, request.RememberMe, cancellationToken);
            MfaLoginCookie.Append(Response, token, TimeSpan.FromSeconds(mfaOptions.Value.LoginChallengeLifetimeSeconds));
            return Ok(LoginResponse.MfaPending(MfaService.AvailableMethods(mfa)));
        }

        await sessionManager.SignInAsync(HttpContext, user.UserGuid, request.RememberMe, cancellationToken);
        return Ok(SignedIn(user.UserGuid, user.FirstName, user.LastName, user.Login, user.Email, user.IsAdmin, request.ReturnUrl));
    }

    [EndpointSummary("Second facteur : code de l'application d'authentification")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [HttpPost("mfa/totp")]
    [EnableRateLimiting(AuthConstants.MfaRateLimitPolicy)]
    public async Task<ActionResult<LoginResponse>> MfaTotp(MfaCodeRequest request, CancellationToken cancellationToken)
    {
        var outcome = await mfaService.VerifyTotpLoginAsync(MfaLoginCookie.Read(Request), request.Code, cancellationToken);
        return await FinishMfaLoginAsync(outcome, request.ReturnUrl, "Code incorrect.", cancellationToken);
    }

    [EndpointSummary("Second facteur : code de secours")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [EndpointDescription("Chaque code ne sert qu'une fois.")]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [HttpPost("mfa/recovery")]
    [EnableRateLimiting(AuthConstants.MfaRateLimitPolicy)]
    public async Task<ActionResult<LoginResponse>> MfaRecovery(MfaCodeRequest request, CancellationToken cancellationToken)
    {
        var outcome = await mfaService.VerifyRecoveryLoginAsync(MfaLoginCookie.Read(Request), request.Code, cancellationToken);
        return await FinishMfaLoginAsync(outcome, request.ReturnUrl, "Code de secours incorrect ou déjà utilisé.", cancellationToken);
    }

    /// <summary>WebAuthn assertion options (JSON as expected by navigator.credentials.get, binary fields in base64url).</summary>
    [EndpointSummary("Second facteur : options de la clé de sécurité")]
    [EndpointDescription("Options à passer à `navigator.credentials.get()` (champs binaires en base64url).")]
    [ProducesResponseType<AssertionOptions>(StatusCodes.Status200OK, "application/json")]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [HttpPost("mfa/webauthn/options")]
    [EnableRateLimiting(AuthConstants.MfaRateLimitPolicy)]
    public async Task<IActionResult> MfaWebAuthnOptions(CancellationToken cancellationToken)
    {
        var options = await mfaService.GetWebAuthnLoginOptionsAsync(MfaLoginCookie.Read(Request), cancellationToken);
        return options is null ? MfaExpired() : Content(options.ToJson(), "application/json");
    }

    [EndpointSummary("Second facteur : clé de sécurité (WebAuthn)")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [HttpPost("mfa/webauthn")]
    [EnableRateLimiting(AuthConstants.MfaRateLimitPolicy)]
    public async Task<ActionResult<LoginResponse>> MfaWebAuthn(MfaWebAuthnLoginRequest request, CancellationToken cancellationToken)
    {
        var outcome = await mfaService.VerifyWebAuthnLoginAsync(MfaLoginCookie.Read(Request), request.Assertion, cancellationToken);
        return await FinishMfaLoginAsync(outcome, request.ReturnUrl, "La clé de sécurité n'a pas été reconnue.", cancellationToken);
    }

    /// <summary>Same answer, in the same time, whether or not the account exists: the lookup is done in the background.</summary>
    [EndpointSummary("Mot de passe oublié : demander un lien")]
    [EndpointDescription("Envoie par email un lien à usage unique, valable 30 min. Avec un login : pour ce compte. Avec un email : un seul message, avec le login et le lien de chaque compte actif qui a cette adresse. La réponse est la même si aucun compte ne correspond. 3 liens par heure et par compte au plus. 503 : l'envoi d'emails n'est pas configuré, ou est surchargé.")]
    [ProducesResponseType(StatusCodes.Status202Accepted)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    [HttpPost("password/forgot")]
    [EnableRateLimiting(AuthConstants.AuthRateLimitPolicy)]
    public IActionResult ForgotPassword(ForgotPasswordRequest request) =>
        passwordResetService.TryRequest(request.Identifier)
            ? Accepted()
            : Problem(
                title: "L'envoi d'emails est indisponible. Réessayez plus tard ou contactez un administrateur.",
                statusCode: StatusCodes.Status503ServiceUnavailable);

    [EndpointSummary("Mot de passe oublié : choisir un nouveau mot de passe")]
    [EndpointDescription("Le lien ne sert qu'une fois. Toutes les sessions de l'utilisateur sont fermées et aucune n'est ouverte : il se connecte ensuite normalement, avec son second facteur s'il en a un.")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [HttpPost("password/reset")]
    [EnableRateLimiting(AuthConstants.AuthRateLimitPolicy)]
    public async Task<IActionResult> ResetPassword(ResetPasswordRequest request, CancellationToken cancellationToken)
    {
        if (PasswordPolicy.Check(request.Password) is { } refusal)
        {
            return Problem(title: refusal, statusCode: StatusCodes.Status400BadRequest);
        }

        return await passwordResetService.CompleteAsync(request.Token, request.Password, cancellationToken)
            ? NoContent()
            : Problem(
                title: "Ce lien n'est plus valable. Demandez-en un nouveau.",
                statusCode: StatusCodes.Status400BadRequest);
    }

    [EndpointSummary("Se déconnecter")]
    [EndpointDescription("Ferme la session SSO. Une application cliente utilise plutôt `GET /oauth/logout`.")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [HttpPost("logout")]
    public async Task<IActionResult> Logout(CancellationToken cancellationToken)
    {
        await sessionManager.SignOutAsync(HttpContext, cancellationToken);
        MfaLoginCookie.Delete(Response);
        return NoContent();
    }

    [EndpointSummary("Utilisateur connecté")]
    [HttpGet("me")]
    [Authorize(Policy = AuthConstants.SessionPolicy)]
    public async Task<ActionResult<CurrentUserResponse>> Me(CancellationToken cancellationToken)
    {
        if (!Guid.TryParse(User.FindFirst(AuthConstants.Claims.Subject)?.Value, out var userGuid))
        {
            return Unauthorized();
        }

        var user = await userService.GetByGuidAsync(userGuid, cancellationToken);
        return user is null
            ? Unauthorized()
            : Ok(new CurrentUserResponse(user.UserGuid, user.FirstName, user.LastName, user.Login, user.Email, user.IsAdmin));
    }

    private async Task<ActionResult<LoginResponse>> FinishMfaLoginAsync(
        MfaLoginOutcome outcome, string? returnUrl, string invalidMessage, CancellationToken cancellationToken)
    {
        switch (outcome.Status)
        {
            case MfaLoginStatus.Invalid:
                return Problem(title: invalidMessage, statusCode: StatusCodes.Status400BadRequest);
            case MfaLoginStatus.Expired:
                return MfaExpired();
            case MfaLoginStatus.Locked:
                return AccountLocked(outcome.RetryAfter);
        }

        MfaLoginCookie.Delete(Response);
        var user = await userService.GetByGuidAsync(outcome.UserGuid, cancellationToken);
        if (user is null || !user.IsActive)
        {
            return MfaExpired();
        }

        await sessionManager.SignInAsync(HttpContext, outcome.UserGuid, outcome.IsPersistent, cancellationToken);
        return Ok(SignedIn(user.UserGuid, user.FirstName, user.LastName, user.Login, user.Email, user.IsAdmin, returnUrl));
    }

    /// <summary>401: no pending login any more (expired, too many attempts, already used). Back to the password.</summary>
    private ObjectResult MfaExpired()
    {
        MfaLoginCookie.Delete(Response);
        return Problem(
            title: "La connexion a expiré. Saisissez à nouveau votre mot de passe.",
            statusCode: StatusCodes.Status401Unauthorized);
    }

    /// <summary>429 for a locked login identifier: same answer whether or not the account exists.</summary>
    private ObjectResult AccountLocked(TimeSpan retryAfter)
    {
        Response.Headers.RetryAfter = ProtectionMessages.RetryAfterHeader(retryAfter);
        return Problem(title: LoginProtectionService.LockedMessage(retryAfter), statusCode: StatusCodes.Status429TooManyRequests);
    }

    private static LoginResponse SignedIn(Guid userGuid, string firstName, string lastName, string login, string email, bool isAdmin, string? returnUrl) =>
        new(userGuid, firstName, lastName, login, email, isAdmin, ReturnUrlValidator.IsLocal(returnUrl) ? returnUrl : null);
}
