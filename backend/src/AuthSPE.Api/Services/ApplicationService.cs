using System.Security.Cryptography;
using AuthSPE.Api.Data.Repositories;
using AuthSPE.Api.Models.Dtos;
using AuthSPE.Api.Models.Entities;
using AuthSPE.Api.Webhooks;

namespace AuthSPE.Api.Services;

public sealed class ApplicationService(
    IApplicationRepository repository,
    IPasswordHasher passwordHasher,
    IWebhookRepository webhookRepository,
    WebhookSignal webhookSignal) : IApplicationService
{
    public async Task<CreateApplicationResponse> CreateAsync(CreateApplicationRequest request, CancellationToken cancellationToken)
    {
        var clientSecret = GenerateClientSecret();
        var clientSecretHash = passwordHasher.Hash(clientSecret);

        var applicationGuid = await repository.CreateAsync(
            request.Name,
            request.Url,
            request.ClientId,
            clientSecretHash,
            request.WebhookUrl,
            request.AllowUserApi,
            request.RedirectUris,
            cancellationToken);

        return new CreateApplicationResponse(applicationGuid, request.ClientId, clientSecret);
    }

    public async Task<ApplicationDto?> GetByGuidAsync(Guid applicationGuid, CancellationToken cancellationToken)
    {
        var entity = await repository.GetByGuidAsync(applicationGuid, cancellationToken);
        return entity is null ? null : ToDto(entity);
    }

    public async Task<bool> UpdateAsync(Guid applicationGuid, UpdateApplicationRequest request, CancellationToken cancellationToken)
    {
        var existing = await repository.GetByGuidAsync(applicationGuid, cancellationToken);
        if (existing is null)
        {
            return false;
        }

        await repository.UpdateAsync(applicationGuid, request.Name, request.Url, request.WebhookUrl, request.IsActive, request.AllowUserApi, cancellationToken);
        return true;
    }

    public async Task<RegenerateApplicationSecretResponse> RegenerateSecretAsync(Guid applicationGuid, CancellationToken cancellationToken)
    {
        var clientSecret = GenerateClientSecret();
        var clientSecretHash = passwordHasher.Hash(clientSecret);
        await repository.RegenerateSecretAsync(applicationGuid, clientSecretHash, cancellationToken);
        return new RegenerateApplicationSecretResponse(clientSecret);
    }

    public async Task<IReadOnlyList<ApplicationDto>> SearchAsync(
        string? nameFilter,
        bool? isActive,
        int pageNumber,
        int pageSize,
        CancellationToken cancellationToken)
    {
        var entities = await repository.SearchAsync(nameFilter, isActive, pageNumber, pageSize, cancellationToken);
        return entities.Select(ToDto).ToList();
    }

    public Task DeleteAsync(Guid applicationGuid, CancellationToken cancellationToken)
        => repository.DeleteAsync(applicationGuid, cancellationToken);

    public async Task<IReadOnlyList<WebhookDeliveryDto>> ListWebhookDeliveriesAsync(Guid applicationGuid, CancellationToken cancellationToken)
    {
        var deliveries = await webhookRepository.ListByApplicationAsync(applicationGuid, 20, cancellationToken);
        return deliveries.Select(d => new WebhookDeliveryDto(
            d.EventGuid,
            d.EventType,
            d.UserGuid,
            d.CreatedAtUtc,
            d.DeliveredAtUtc is not null ? "delivered" : d.AbandonedAtUtc is not null ? "abandoned" : "pending",
            d.AttemptCount,
            d.LastAttemptAtUtc,
            d.LastStatusCode,
            d.LastError,
            d.DeliveredAtUtc is null && d.AbandonedAtUtc is null ? d.NextAttemptAtUtc : null)).ToList();
    }

    public async Task<bool> SendWebhookTestAsync(Guid applicationGuid, CancellationToken cancellationToken)
    {
        var queued = await webhookRepository.EnqueueTestAsync(applicationGuid, cancellationToken);
        if (queued)
        {
            webhookSignal.Notify();
        }

        return queued;
    }

    private static string GenerateClientSecret() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace("+", "-").Replace("/", "_").Replace("=", "");

    private static ApplicationDto ToDto(ApplicationEntity entity) => new(
        entity.ApplicationGuid,
        entity.Name,
        entity.Url,
        entity.ClientId,
        entity.WebhookUrl,
        entity.IsActive,
        entity.AllowUserApi,
        entity.CreatedAtUtc,
        entity.ModifiedAtUtc,
        entity.RedirectUris);
}
