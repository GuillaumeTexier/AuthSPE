using System.ComponentModel;
using AuthSPE.Api.Auth;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.OpenApi;
using AuthSPE.Api.Services;
using AuthSPE.Api.Webhooks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AuthSPE.Api.Controllers;

/// <summary>Managing client applications is reserved to AuthSPE administrators.</summary>
[Tags(ApiTags.Applications)]
[ApiController]
[Authorize(Policy = AuthConstants.AdminPolicy)]
[Route("api/applications")]
public sealed class ApplicationsController(IApplicationService applicationService) : ControllerBase
{
    [EndpointSummary("Déclarer une application")]
    [EndpointDescription("Le `client_secret` est renvoyé en clair dans la réponse, une seule fois : seule son empreinte est conservée. L'URL de webhook est facultative.")]
    [ProducesResponseType<CreateApplicationResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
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

    [EndpointSummary("Lire une application")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [HttpGet("{applicationGuid:guid}")]
    public async Task<ActionResult<ApplicationDto>> GetByGuid(Guid applicationGuid, CancellationToken cancellationToken)
    {
        var application = await applicationService.GetByGuidAsync(applicationGuid, cancellationToken);
        return application is null ? NotFound() : Ok(application);
    }

    [EndpointSummary("Rechercher des applications")]
    [EndpointDescription("Filtre facultatif sur le nom et sur l'état actif, résultats paginés.")]
    [HttpGet]
    public async Task<ActionResult<IReadOnlyList<ApplicationDto>>> Search(
        [FromQuery, Description("Texte cherché dans le nom de l'application.")] string? search,
        [FromQuery, Description("true : applications actives seulement ; false : désactivées seulement ; absent : toutes.")] bool? isActive,
        [FromQuery, Description("Page, à partir de 1.")] int page = 1,
        [FromQuery, Description("Nombre de résultats par page.")] int pageSize = 50,
        CancellationToken cancellationToken = default)
    {
        var results = await applicationService.SearchAsync(search, isActive, page, pageSize, cancellationToken);
        return Ok(results);
    }

    [EndpointSummary("Modifier une application")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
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

    [EndpointSummary("Générer un nouveau client_secret")]
    [EndpointDescription("L'ancien secret cesse aussitôt de fonctionner. Le nouveau n'est affiché que cette fois.")]
    [HttpPost("{applicationGuid:guid}/regenerate-secret")]
    public async Task<ActionResult<RegenerateApplicationSecretResponse>> RegenerateSecret(Guid applicationGuid, CancellationToken cancellationToken)
    {
        var response = await applicationService.RegenerateSecretAsync(applicationGuid, cancellationToken);
        return Ok(response);
    }

    [EndpointSummary("Désactiver une application")]
    [EndpointDescription("L'application est désactivée, pas effacée : elle ne peut plus connecter d'utilisateurs ni obtenir de jetons, et ne reçoit plus de webhooks.")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [HttpDelete("{applicationGuid:guid}")]
    public async Task<IActionResult> Delete(Guid applicationGuid, CancellationToken cancellationToken)
    {
        await applicationService.DeleteAsync(applicationGuid, cancellationToken);
        return NoContent();
    }

    /// <summary>The 20 most recent webhook notifications sent (or to be sent) to the application.</summary>
    [EndpointSummary("Derniers envois du webhook")]
    [EndpointDescription("Les 20 notifications les plus récentes : état, nombre d'essais, dernière réponse, prochain essai.")]
    [HttpGet("{applicationGuid:guid}/webhook/deliveries")]
    public async Task<ActionResult<IReadOnlyList<WebhookDeliveryDto>>> WebhookDeliveries(Guid applicationGuid, CancellationToken cancellationToken) =>
        Ok(await applicationService.ListWebhookDeliveriesAsync(applicationGuid, cancellationToken));

    /// <summary>Queues a test notification (event urn:authspe:event:test, no user).</summary>
    [EndpointSummary("Envoyer un webhook de test")]
    [EndpointDescription("Met en file un événement `urn:authspe:event:test`, sans utilisateur. L'application doit être active et avoir une URL de webhook.")]
    [ProducesResponseType(StatusCodes.Status202Accepted)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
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
