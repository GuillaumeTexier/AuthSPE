using AuthSPE.Api.Auth;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthSPE.Api.Controllers;

/// <summary>
/// AuthSPE's own SSO session: the login page posts here, which opens a server-side session and sets
/// the HttpOnly session cookie used by the admin pages and by /oauth/authorize to know who is signed in.
/// </summary>
[ApiController]
[Route("api/auth")]
public sealed class AuthController(IUserService userService, SessionManager sessionManager) : ControllerBase
{
    [HttpPost("login")]
    [EnableRateLimiting(AuthConstants.AuthRateLimitPolicy)]
    public async Task<ActionResult<LoginResponse>> Login(LoginRequest request, CancellationToken cancellationToken)
    {
        var user = await userService.VerifyCredentialsAsync(request.Email, request.Password, cancellationToken);
        if (user is null)
        {
            return Unauthorized();
        }

        await sessionManager.SignInAsync(HttpContext, user.UserGuid, request.RememberMe, cancellationToken);

        var redirectUrl = ReturnUrlValidator.IsLocal(request.ReturnUrl) ? request.ReturnUrl : null;
        return Ok(new LoginResponse(user.UserGuid, user.FirstName, user.LastName, user.Email, user.IsAdmin, redirectUrl));
    }

    [HttpPost("logout")]
    public async Task<IActionResult> Logout(CancellationToken cancellationToken)
    {
        await sessionManager.SignOutAsync(HttpContext, cancellationToken);
        return NoContent();
    }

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
            : Ok(new CurrentUserResponse(user.UserGuid, user.FirstName, user.LastName, user.Email, user.IsAdmin));
    }
}
