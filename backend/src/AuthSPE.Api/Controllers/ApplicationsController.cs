using AuthSPE.Api.Auth;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Services;
using AuthSPE.Api.Webhooks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AuthSPE.Api.Controllers;

/// <summary>Managing client applications is reserved to AuthSPE administrators.</summary>
[ApiController]
[Authorize(Policy = AuthConstants.AdminPolicy)]
[Route("api/applications")]
public sealed class ApplicationsController(IApplicationService applicationService) : ControllerBase
{
    [HttpPost]
    public async Task<ActionResult<CreateApplicationResponse>> Create(CreateApplicationRequest request, CancellationToken cancellationToken)
    {
        if (InvalidWebhookUrl(request.WebhookUrl) is { } invalid)
        {
            return invalid;
        }

        var response = await applicationService.CreateAsync(request, cancellationToken);
        return CreatedAtAction(nameof(GetByGuid), new { applicationGuid = response.ApplicationGuid }, response);
    }

    [HttpGet("{applicationGuid:guid}")]
    public async Task<ActionResult<ApplicationDto>> GetByGuid(Guid applicationGuid, CancellationToken cancellationToken)
    {
        var application = await applicationService.GetByGuidAsync(applicationGuid, cancellationToken);
        return application is null ? NotFound() : Ok(application);
    }

    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<ApplicationDto>>> Search(
        [FromQuery] string? search,
        [FromQuery] bool? isActive,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50,
        CancellationToken cancellationToken = default)
    {
        var results = await applicationService.SearchAsync(search, isActive, page, pageSize, cancellationToken);
        return Ok(results);
    }

    [HttpPut("{applicationGuid:guid}")]
    public async Task<IActionResult> Update(Guid applicationGuid, UpdateApplicationRequest request, CancellationToken cancellationToken)
    {
        if (InvalidWebhookUrl(request.WebhookUrl) is { } invalid)
        {
            return invalid;
        }

        var updated = await applicationService.UpdateAsync(applicationGuid, request, cancellationToken);
        return updated ? NoContent() : NotFound();
    }

    [HttpPost("{applicationGuid:guid}/regenerate-secret")]
    public async Task<ActionResult<RegenerateApplicationSecretResponse>> RegenerateSecret(Guid applicationGuid, CancellationToken cancellationToken)
    {
        var response = await applicationService.RegenerateSecretAsync(applicationGuid, cancellationToken);
        return Ok(response);
    }

    [HttpDelete("{applicationGuid:guid}")]
    public async Task<IActionResult> Delete(Guid applicationGuid, CancellationToken cancellationToken)
    {
        await applicationService.DeleteAsync(applicationGuid, cancellationToken);
        return NoContent();
    }

    /// <summary>The 20 most recent webhook notifications sent (or to be sent) to the application.</summary>
    [HttpGet("{applicationGuid:guid}/webhook/deliveries")]
    public async Task<ActionResult<IReadOnlyList<WebhookDeliveryDto>>> WebhookDeliveries(Guid applicationGuid, CancellationToken cancellationToken) =>
        Ok(await applicationService.ListWebhookDeliveriesAsync(applicationGuid, cancellationToken));

    /// <summary>Queues a test notification (event urn:authspe:event:test, no user).</summary>
    [HttpPost("{applicationGuid:guid}/webhook/test")]
    public async Task<IActionResult> WebhookTest(Guid applicationGuid, CancellationToken cancellationToken) =>
        await applicationService.SendWebhookTestAsync(applicationGuid, cancellationToken)
            ? Accepted()
            : Problem(title: "L'application doit être active et avoir une URL de webhook.", statusCode: StatusCodes.Status409Conflict);

    private ActionResult? InvalidWebhookUrl(string? webhookUrl)
    {
        if (string.IsNullOrWhiteSpace(webhookUrl) || WebhookUrl.IsValid(webhookUrl))
        {
            return null;
        }

        ModelState.AddModelError(nameof(CreateApplicationRequest.WebhookUrl),
            "L'URL du webhook doit être une adresse http(s) complète, par exemple https://app.exemple.fr/webhooks/authspe.");
        return ValidationProblem(ModelState);
    }
}
