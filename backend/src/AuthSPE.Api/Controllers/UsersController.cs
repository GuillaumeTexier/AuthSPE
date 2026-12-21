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
public sealed class UsersController(IUserService userService, MfaService mfaService) : ControllerBase
{
    [EndpointSummary("Créer un utilisateur")]
    [EndpointDescription("Envoie le webhook `user-created` aux applications qui en ont un.")]
    [ProducesResponseType<CreateUserResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [HttpPost]
    public async Task<ActionResult<CreateUserResponse>> Create(CreateUserRequest request, CancellationToken cancellationToken)
    {
        var response = await userService.CreateAsync(request, cancellationToken);
        return CreatedAtAction(nameof(GetByGuid), new { userGuid = response.UserGuid }, response);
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
    [EndpointDescription("Recherche dans le nom, le prénom, l'email et le numéro de licence, filtre facultatif sur l'état actif, résultats paginés.")]
    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<UserDto>>> Search(
        [FromQuery, Description("Texte cherché dans le nom, le prénom, l'email ou le numéro de licence.")] string? search,
        [FromQuery, Description("true : comptes actifs seulement ; false : désactivés seulement ; absent : tous.")] bool? isActive,
        [FromQuery, Description("Page, à partir de 1.")] int page = 1,
        [FromQuery, Description("Nombre de résultats par page.")] int pageSize = 50,
        CancellationToken cancellationToken = default)
    {
        var results = await userService.SearchAsync(search, isActive, page, pageSize, cancellationToken);
        return Ok(results);
    }

    [EndpointSummary("Modifier un utilisateur")]
    [EndpointDescription("Nom, prénom, licence, email et activation. Envoie le webhook `user-updated` si une valeur change. Un administrateur ne peut pas désactiver son propre compte.")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [HttpPut("{userGuid:guid}")]
    public async Task<IActionResult> Update(Guid userGuid, UpdateUserRequest request, CancellationToken cancellationToken)
    {
        if (!request.IsActive && IsCurrentUser(userGuid))
        {
            return CannotDeactivateSelf();
        }

        var updated = await userService.UpdateAsync(userGuid, request, cancellationToken);
        return updated ? NoContent() : NotFound();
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
