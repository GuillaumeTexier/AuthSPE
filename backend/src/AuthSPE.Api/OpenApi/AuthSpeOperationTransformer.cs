using System.Text.Json.Nodes;
using AuthSPE.Api.Auth;
using AuthSPE.Api.Controllers;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.OpenApi;

namespace AuthSPE.Api.OpenApi;

/// <summary>
/// Per-operation content the generator cannot infer: which security schemes an endpoint accepts
/// (from its authorization policies), the 401/403/429 answers that follow, and the form body of
/// /oauth/token, which the controller reads by hand.
/// </summary>
public sealed class AuthSpeOperationTransformer : IOpenApiOperationTransformer
{
    public Task TransformAsync(OpenApiOperation operation, OpenApiOperationTransformerContext context, CancellationToken cancellationToken)
    {
        var metadata = context.Description.ActionDescriptor.EndpointMetadata;
        var policies = metadata.OfType<IAuthorizeData>().Select(a => a.Policy).ToHashSet();

        // Every [Authorize] applies: an action-level Admin policy narrows a controller-level AdminOrUserApi.
        string[] schemes =
            policies.Contains(AuthConstants.AdminPolicy) ? [AuthSpeDocumentTransformer.SessionScheme]
            : policies.Contains(AuthConstants.AdminOrUserApiPolicy) ? [AuthSpeDocumentTransformer.ClientCredentialsScheme, AuthSpeDocumentTransformer.SessionScheme]
            : policies.Contains(AuthConstants.SessionPolicy) ? [AuthSpeDocumentTransformer.SessionScheme]
            : policies.Contains(AuthConstants.UserInfoPolicy) ? [AuthSpeDocumentTransformer.UserAccessScheme]
            : [];

        operation.Responses ??= new OpenApiResponses();
        if (schemes.Length > 0)
        {
            // One requirement per scheme: any one of them is enough.
            operation.Security = schemes
                .Select(scheme => new OpenApiSecurityRequirement
                {
                    [new OpenApiSecuritySchemeReference(scheme, context.Document)] = []
                })
                .ToList();

            operation.Responses.TryAdd("401", new OpenApiResponse { Description = "Non authentifié : session absente ou expirée, jeton absent, invalide ou expiré." });
        }

        if (policies.Contains(AuthConstants.AdminPolicy))
        {
            operation.Responses.TryAdd("403", new OpenApiResponse { Description = "Authentifié, mais pas administrateur." });
        }
        else if (policies.Contains(AuthConstants.AdminOrUserApiPolicy))
        {
            operation.Responses.TryAdd("403", new OpenApiResponse { Description = "Ni administrateur, ni application autorisée à utiliser l'API utilisateurs." });
        }

        if (metadata.OfType<EnableRateLimitingAttribute>().Any())
        {
            operation.Responses.TryAdd("429", new OpenApiResponse
            {
                Description = "Trop de tentatives depuis cette adresse IP, ou compte bloqué temporairement. Réessayer après le délai de l'en-tête `Retry-After`."
            });
        }

        if (context.Description.ActionDescriptor is ControllerActionDescriptor { ActionName: nameof(OAuthController.Token) } action
            && action.ControllerTypeInfo.AsType() == typeof(OAuthController))
        {
            operation.RequestBody = TokenRequestBody();
        }

        KeepJsonOnly(operation.RequestBody?.Content);
        foreach (var response in operation.Responses.Values)
        {
            KeepJsonOnly(response.Content);
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// MVC lists every output formatter (text/plain, application/json, text/json) for each JSON body:
    /// only application/json is worth documenting. Other types (text/plain errors of /oauth/authorize,
    /// forms) stay when there is no JSON alternative.
    /// </summary>
    private static void KeepJsonOnly(IDictionary<string, OpenApiMediaType>? content)
    {
        if (content is null || !content.ContainsKey("application/json"))
        {
            return;
        }

        foreach (var mediaType in content.Keys.Where(k => k is "text/plain" or "text/json").ToList())
        {
            content.Remove(mediaType);
        }
    }

    private static OpenApiRequestBody TokenRequestBody() => new()
    {
        Required = true,
        Description =
            "Le client s'authentifie de préférence par l'en-tête `Authorization: Basic` (`client_secret_basic`), " +
            "sinon par les champs `client_id` et `client_secret` (`client_secret_post`).",
        Content = new Dictionary<string, OpenApiMediaType>
        {
            ["application/x-www-form-urlencoded"] = new()
            {
                Schema = new OpenApiSchema
                {
                    Type = JsonSchemaType.Object,
                    Required = new HashSet<string> { "grant_type" },
                    Properties = new Dictionary<string, IOpenApiSchema>
                    {
                        ["grant_type"] = new OpenApiSchema
                        {
                            Type = JsonSchemaType.String,
                            Enum = [JsonValue.Create("authorization_code"), JsonValue.Create("client_credentials")],
                            Description = "`authorization_code` : échange du code reçu sur la redirect_uri. `client_credentials` : jeton d'application pour l'API utilisateurs."
                        },
                        ["code"] = new OpenApiSchema
                        {
                            Type = JsonSchemaType.String,
                            Description = "`authorization_code` seulement : code reçu, à usage unique, valable 60 s."
                        },
                        ["redirect_uri"] = new OpenApiSchema
                        {
                            Type = JsonSchemaType.String,
                            Description = "`authorization_code` seulement : exactement celle passée à /oauth/authorize."
                        },
                        ["code_verifier"] = new OpenApiSchema
                        {
                            Type = JsonSchemaType.String,
                            Description = "`authorization_code` seulement : secret PKCE dont le `code_challenge` est le SHA-256 en base64url."
                        },
                        ["client_id"] = new OpenApiSchema
                        {
                            Type = JsonSchemaType.String,
                            Description = "Seulement sans en-tête `Authorization: Basic`."
                        },
                        ["client_secret"] = new OpenApiSchema
                        {
                            Type = JsonSchemaType.String,
                            Description = "Seulement sans en-tête `Authorization: Basic`."
                        }
                    }
                }
            }
        }
    };
}
