using AuthSPE.Api.Auth;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AuthSPE.Api.Controllers;

/// <summary>
/// Search, create and modify: administrators (session cookie) or applications allowed to use the
/// user API (client_credentials token). Password, admin rights and deactivation: administrators only.
/// </summary>
[ApiController]
[Authorize(Policy = AuthConstants.AdminOrUserApiPolicy)]
[Route("api/users")]
public sealed class UsersController(IUserService userService, MfaService mfaService) : ControllerBase
{
    [HttpPost]
    public async Task<ActionResult<CreateUserResponse>> Create(CreateUserRequest request, CancellationToken cancellationToken)
    {
        var response = await userService.CreateAsync(request, cancellationToken);
        return CreatedAtAction(nameof(GetByGuid), new { userGuid = response.UserGuid }, response);
    }

    [HttpGet("{userGuid:guid}")]
    public async Task<ActionResult<UserDto>> GetByGuid(Guid userGuid, CancellationToken cancellationToken)
    {
        var user = await userService.GetByGuidAsync(userGuid, cancellationToken);
        return user is null ? NotFound() : Ok(user);
    }

    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<UserDto>>> Search(
        [FromQuery] string? search,
        [FromQuery] bool? isActive,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50,
        CancellationToken cancellationToken = default)
    {
        var results = await userService.SearchAsync(search, isActive, page, pageSize, cancellationToken);
        return Ok(results);
    }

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

    [HttpPut("{userGuid:guid}/password")]
    [Authorize(Policy = AuthConstants.AdminPolicy)]
    public async Task<IActionResult> UpdatePassword(Guid userGuid, UpdateUserPasswordRequest request, CancellationToken cancellationToken)
    {
        var updated = await userService.UpdatePasswordAsync(userGuid, request, cancellationToken);
        return updated ? NoContent() : NotFound();
    }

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
