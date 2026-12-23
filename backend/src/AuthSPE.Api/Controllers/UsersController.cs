using System.ComponentModel;
using AuthSPE.Api.Auth;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.OpenApi;
using AuthSPE.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AuthSPE.Api.Controllers;

/// <summary>
/// Search, create and modify: administrators (session cookie) or applications allowed to use the
/// user API (client_credentials token). Password, admin rights and deactivation: administrators only.
/// </summary>
[Tags(ApiTags.Users)]
[ApiController]
[Authorize(Policy = AuthConstants.AdminOrUserApiPolicy)]
[Route("api/users")]
public sealed class UsersController(
    IUserService userService,
    MfaService mfaService,
    PasswordResetService passwordResetService) : ControllerBase
{
    [EndpointSummary("Créer un utilisateur")]
    [EndpointDescription("Sans `login`, l'utilisateur reçoit prenom.nom, suivi d'un numéro s'il est déjà pris ; la réponse donne le login attribué. 409 : login demandé déjà utilisé. Envoie le webhook `user-created` aux applications qui en ont un.")]
    [ProducesResponseType<CreateUserResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    [HttpPost]
    public async Task<ActionResult<CreateUserResponse>> Create(CreateUserRequest request, CancellationToken cancellationToken)
    {
        try
        {
            var response = await userService.CreateAsync(request, cancellationToken);
            return CreatedAtAction(nameof(GetByGuid), new { userGuid = response.UserGuid }, response);
        }
        catch (LoginNameException e)
        {
            return Problem(title: e.Message, statusCode: e.StatusCode);
        }
    }

    [EndpointSummary("Lire un utilisateur")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [HttpGet("{userGuid:guid}")]
    public async Task<ActionResult<UserDto>> GetByGuid(Guid userGuid, CancellationToken cancellationToken)
    {
        var user = await userService.GetByGuidAsync(userGuid, cancellationToken);
        return user is null ? NotFound() : Ok(user);
    }

    [EndpointSummary("Rechercher des utilisateurs")]
    [EndpointDescription("Recherche dans le nom, le prénom, le login, l'email et le numéro de licence, filtre facultatif sur l'état actif, résultats paginés.")]
    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<UserDto>>> Search(
        [FromQuery, Description("Texte cherché dans le nom, le prénom, le login, l'email ou le numéro de licence.")] string? search,
        [FromQuery, Description("true : comptes actifs seulement ; false : désactivés seulement ; absent : tous.")] bool? isActive,
        [FromQuery, Description("Page, à partir de 1.")] int page = 1,
        [FromQuery, Description("Nombre de résultats par page.")] int pageSize = 50,
        CancellationToken cancellationToken = default)
    {
        var results = await userService.SearchAsync(search, isActive, page, pageSize, cancellationToken);
        return Ok(results);
    }

    [EndpointSummary("Modifier un utilisateur")]
    [EndpointDescription("Nom, prénom, licence, email, login et activation ; le login est inchangé s'il est absent. 409 : login déjà utilisé. Envoie le webhook `user-updated` si une valeur change. Un administrateur ne peut pas désactiver son propre compte.")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    [HttpPut("{userGuid:guid}")]
    public async Task<IActionResult> Update(Guid userGuid, UpdateUserRequest request, CancellationToken cancellationToken)
    {
        if (!request.IsActive && IsCurrentUser(userGuid))
        {
            return CannotDeactivateSelf();
        }

        try
        {
            var updated = await userService.UpdateAsync(userGuid, request, cancellationToken);
            return updated ? NoContent() : NotFound();
        }
        catch (LoginNameException e)
        {
            return Problem(title: e.Message, statusCode: e.StatusCode);
        }
    }

    [EndpointSummary("Changer le mot de passe d'un utilisateur")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [HttpPut("{userGuid:guid}/password")]
    [Authorize(Policy = AuthConstants.AdminPolicy)]
    public async Task<IActionResult> UpdatePassword(Guid userGuid, UpdateUserPasswordRequest request, CancellationToken cancellationToken)
    {
        var updated = await userService.UpdatePasswordAsync(userGuid, request, cancellationToken);
        return updated ? NoContent() : NotFound();
    }

    [EndpointSummary("Envoyer un lien de réinitialisation du mot de passe")]
    [EndpointDescription("L'utilisateur reçoit par email un lien à usage unique et choisit lui-même son nouveau mot de passe. 3 liens par heure et par compte au plus, demandes de l'utilisateur comprises (429 au-delà). 409 : compte désactivé. 503 : l'envoi d'emails n'est pas configuré, ou est surchargé.")]
    [ProducesResponseType(StatusCodes.Status202Accepted)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    [HttpPost("{userGuid:guid}/password/reset-link")]
    [Authorize(Policy = AuthConstants.AdminPolicy)]
    public async Task<IActionResult> SendPasswordResetLink(Guid userGuid, CancellationToken cancellationToken) =>
        await passwordResetService.SendLinkAsync(userGuid, cancellationToken) switch
        {
            ResetLinkOutcome.Queued => Accepted(),
            ResetLinkOutcome.UnknownUser => NotFound(),
            ResetLinkOutcome.InactiveUser => Problem(
                title: "Ce compte est désactivé.",
                statusCode: StatusCodes.Status409Conflict),
            ResetLinkOutcome.TooManyLinks => Problem(
                title: "Trop de liens ont déjà été envoyés à cet utilisateur. Réessayez dans une heure.",
                statusCode: StatusCodes.Status429TooManyRequests),
            _ => Problem(
                title: "L'envoi d'emails est indisponible (serveur SMTP non configuré ou surchargé).",
                statusCode: StatusCodes.Status503ServiceUnavailable)
        };

    [EndpointSummary("Donner ou retirer les droits d'administrateur")]
    [EndpointDescription("Un administrateur ne peut pas retirer ses propres droits.")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [HttpPut("{userGuid:guid}/admin")]
    [Authorize(Policy = AuthConstants.AdminPolicy)]
    public async Task<IActionResult> SetAdmin(Guid userGuid, SetUserAdminRequest request, CancellationToken cancellationToken)
    {
        // Prevents an administrator from locking everyone out by removing their own rights.
        if (!request.IsAdmin && IsCurrentUser(userGuid))
        {
            return Problem(
                title: "Vous ne pouvez pas retirer vos propres droits d'administrateur.",
                statusCode: StatusCodes.Status400BadRequest);
        }

        var updated = await userService.SetAdminAsync(userGuid, request.IsAdmin, cancellationToken);
        return updated ? NoContent() : NotFound();
    }

    /// <summary>Lost phone or key: removes every second factor of the user (TOTP, keys, recovery codes).</summary>
    [EndpointSummary("Réinitialiser la MFA d'un utilisateur")]
    [EndpointDescription("Téléphone ou clé perdus : retire tous les seconds facteurs (TOTP, clés, codes de secours). L'utilisateur se connecte ensuite avec son seul mot de passe.")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [HttpPost("{userGuid:guid}/mfa/reset")]
    [Authorize(Policy = AuthConstants.AdminPolicy)]
    public async Task<IActionResult> ResetMfa(Guid userGuid, CancellationToken cancellationToken)
    {
        if (await userService.GetByGuidAsync(userGuid, cancellationToken) is null)
        {
            return NotFound();
        }

        await mfaService.ResetAsync(userGuid, cancellationToken);
        return NoContent();
    }

    [EndpointSummary("Désactiver un utilisateur")]
    [EndpointDescription("Le compte est désactivé, pas effacé : il ne peut plus se connecter. Envoie le webhook `user-updated`. Un administrateur ne peut pas désactiver son propre compte.")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [HttpDelete("{userGuid:guid}")]
    [Authorize(Policy = AuthConstants.AdminPolicy)]
    public async Task<IActionResult> Delete(Guid userGuid, CancellationToken cancellationToken)
    {
        if (IsCurrentUser(userGuid))
        {
            return CannotDeactivateSelf();
        }

        await userService.DeleteAsync(userGuid, cancellationToken);
        return NoContent();
    }

    /// <summary>
    /// True when <paramref name="userGuid"/> is the administrator signed in through the session cookie.
    /// Client tokens (client_credentials) never match: their "sub" is a client_id, not a user.
    /// </summary>
    private bool IsCurrentUser(Guid userGuid) =>
        User.HasClaim(AuthConstants.Claims.TokenUse, AuthConstants.TokenUses.Session)
        && Guid.TryParse(User.FindFirst(AuthConstants.Claims.Subject)?.Value, out var currentUserGuid)
        && currentUserGuid == userGuid;

    private ObjectResult CannotDeactivateSelf() => Problem(
        title: "Vous ne pouvez pas désactiver votre propre compte.",
        statusCode: StatusCodes.Status400BadRequest);
}
