using AuthSPE.Api.Models.Dtos;

namespace AuthSPE.Api.Services;

public interface IApplicationService
{
    Task<CreateApplicationResponse> CreateAsync(CreateApplicationRequest request, CancellationToken cancellationToken);
    Task<ApplicationDto?> GetByGuidAsync(Guid applicationGuid, CancellationToken cancellationToken);
    Task<bool> UpdateAsync(Guid applicationGuid, UpdateApplicationRequest request, CancellationToken cancellationToken);
    Task<RegenerateApplicationSecretResponse> RegenerateSecretAsync(Guid applicationGuid, CancellationToken cancellationToken);

    Task<IReadOnlyList<ApplicationDto>> SearchAsync(
        string? nameFilter,
        bool? isActive,
        int pageNumber,
        int pageSize,
        CancellationToken cancellationToken);

    Task DeleteAsync(Guid applicationGuid, CancellationToken cancellationToken);

    /// <summary>The 20 most recent webhook notifications of the application.</summary>
    Task<IReadOnlyList<WebhookDeliveryDto>> ListWebhookDeliveriesAsync(Guid applicationGuid, CancellationToken cancellationToken);

    /// <summary>Queues a test notification; false when the application is inactive or has no webhook URL.</summary>
    Task<bool> SendWebhookTestAsync(Guid applicationGuid, CancellationToken cancellationToken);
}
