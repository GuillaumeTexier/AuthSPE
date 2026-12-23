using System.Text.Json.Nodes;
using AuthSPE.Api.Auth;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.Extensions.Options;
using Microsoft.OpenApi;

namespace AuthSPE.Api.OpenApi;

/// <summary>
/// Document-level content of the API reference: introduction, sections, security schemes (one per
/// authentication scheme of AuthSPE) and the user-modification webhook (OpenAPI 3.1 "webhooks").
/// </summary>
public sealed class AuthSpeDocumentTransformer(IOptions<JwtOptions> jwtOptions) : IOpenApiDocumentTransformer
{
    public const string SessionScheme = "session";
    public const string ClientCredentialsScheme = "clientCredentials";
    public const string UserAccessScheme = "userAccess";

    private const string Introduction =
        """
        AuthSPE est le fournisseur d'identité des applications du Stade Poitevin Escrime : un seul compte par
        personne, une connexion unique (SSO) pour toutes les applications du club.

        ## Intégrer une application

        1. Un administrateur déclare l'application (page Applications) : nom, URL, `client_id`, adresses de
           retour (`redirect_uri`), et au besoin l'accès à l'API utilisateurs et une URL de webhook. Le
           `client_secret` n'est affiché qu'une fois.
        2. **Connexion d'un utilisateur** : rediriger le navigateur vers `GET /oauth/authorize` (PKCE S256
           obligatoire), échanger le `code` reçu contre un jeton avec `POST /oauth/token`, puis lire le profil
           avec `GET /oauth/userinfo` ou directement dans les claims du jeton.
        3. **Déconnexion** : rediriger le navigateur vers `GET /oauth/logout`.
        4. **API utilisateurs** : obtenir un jeton avec `grant_type=client_credentials`, puis appeler
           `/api/users` avec `Authorization: Bearer <jeton>`.

        Les jetons sont des JWT RS256 de courte durée, à vérifier avec la clé publique de
        `/.well-known/jwks.json` (signature, `iss`, `aud`, expiration). Il n'y a ni refresh token, ni groupes,
        ni rôles : l'application gère elle-même ses droits à partir du GUID de l'utilisateur (`sub`).

        **Reconnaître un utilisateur uniquement par son `sub`.** L'email peut être partagé par plusieurs
        personnes (un parent et ses enfants) et le login (`preferred_username`) peut changer.

        ## Erreurs

        Les points d'entrée `/api/*` répondent en cas d'erreur au format *Problem Details* (RFC 9457) :
        le champ `title` contient un message en français, affichable tel quel. Les erreurs de validation
        détaillent les champs dans `errors`. `/oauth/token` répond au format OAuth (`error`,
        `error_description`).

        ## Limites

        Chaque adresse IP a un nombre limité de requêtes par minute, plus bas pour la connexion, la
        délivrance de jetons et le second facteur. Au-delà, la réponse est `429` avec un en-tête
        `Retry-After`. Après plusieurs mots de passe faux, un compte est bloqué quelques minutes (`429`
        aussi). Un `503` avec `Retry-After` signale une surcharge passagère.
        """;

    public Task TransformAsync(OpenApiDocument document, OpenApiDocumentTransformerContext context, CancellationToken cancellationToken)
    {
        document.Info = new OpenApiInfo
        {
            Title = "AuthSPE",
            Version = "v1",
            Description = Introduction
        };

        document.Tags = new HashSet<OpenApiTag>(ApiTags.All.Select(t => new OpenApiTag { Name = t.Name, Description = t.Description }));

        var issuer = jwtOptions.Value.Issuer.TrimEnd('/');
        document.Components ??= new OpenApiComponents();
        document.Components.SecuritySchemes = new Dictionary<string, IOpenApiSecurityScheme>
        {
            [SessionScheme] = new OpenApiSecurityScheme
            {
                Type = SecuritySchemeType.ApiKey,
                In = ParameterLocation.Cookie,
                Name = AuthConstants.SessionCookieName,
                Description =
                    "Session SSO d'AuthSPE : cookie HttpOnly posé par la page de connexion. Réservé aux pages " +
                    "d'AuthSPE et aux administrateurs. Pour essayer ces points d'entrée depuis cette page, se " +
                    "connecter d'abord à AuthSPE dans le même navigateur : le cookie est envoyé automatiquement."
            },
            [ClientCredentialsScheme] = new OpenApiSecurityScheme
            {
                Type = SecuritySchemeType.OAuth2,
                Description =
                    "Jeton d'application (`aud` = `authspe-api`), pour l'API utilisateurs. L'application doit " +
                    "être active et cochée « Autoriser l'API utilisateurs ».",
                Flows = new OpenApiOAuthFlows
                {
                    ClientCredentials = new OpenApiOAuthFlow
                    {
                        TokenUrl = new Uri($"{issuer}/oauth/token"),
                        Scopes = new Dictionary<string, string>()
                    }
                }
            },
            [UserAccessScheme] = new OpenApiSecurityScheme
            {
                Type = SecuritySchemeType.OAuth2,
                Description =
                    "Jeton utilisateur délivré à une application (`aud` = son `client_id`), pour `/oauth/userinfo`. " +
                    "PKCE S256 obligatoire. Pour l'essayer ici, l'adresse de cette page doit être déclarée comme " +
                    "adresse de retour de l'application.",
                Flows = new OpenApiOAuthFlows
                {
                    AuthorizationCode = new OpenApiOAuthFlow
                    {
                        AuthorizationUrl = new Uri($"{issuer}/oauth/authorize"),
                        TokenUrl = new Uri($"{issuer}/oauth/token"),
                        Scopes = new Dictionary<string, string>()
                    }
                }
            }
        };

        document.Webhooks = new Dictionary<string, IOpenApiPathItem>
        {
            ["Modification d'un utilisateur"] = UserChangedWebhook()
        };

        return Task.CompletedTask;
    }

    private static OpenApiPathItem UserChangedWebhook() => new()
    {
        Operations = new Dictionary<HttpMethod, OpenApiOperation>
        {
            [HttpMethod.Post] = new()
            {
                OperationId = "userChangedWebhook",
                Summary = "Utilisateur créé ou modifié",
                Description =
                    """
                    Envoyé par AuthSPE à l'URL de webhook de **chaque application active qui en a une**, à la
                    création d'un utilisateur et à toute modification de son nom, prénom, login, email, licence
                    ou activation (désactivation comprise). Un changement de mot de passe, de droits
                    d'administrateur ou de MFA n'envoie rien.

                    Le corps est un JWT signé (*Security Event Token*, RFC 8417). Une fois décodé :

                    ```json
                    {
                      "iss": "https://auth.exemple.fr",
                      "aud": "<client_id de l'application>",
                      "iat": 1797873121, "exp": 1797876721,
                      "jti": "0335317c-…",
                      "token_use": "webhook",
                      "events": { "urn:authspe:event:user-updated": { "user_guid": "262c9b16-…" } }
                    }
                    ```

                    Événements : `urn:authspe:event:user-created`, `urn:authspe:event:user-updated` et
                    `urn:authspe:event:test` (bouton « Envoyer un test », sans `user_guid`).

                    **À vérifier** : signature RS256 avec `/.well-known/jwks.json`, `iss`, `aud` = son
                    `client_id`, en-tête `typ` = `secevent+jwt`, `token_use` = `webhook`, expiration (1 h).

                    L'avis ne contient aucune donnée personnelle : pour connaître les nouvelles valeurs, lire
                    l'utilisateur avec `GET /api/users/{userGuid}` et un jeton `client_credentials`.

                    **Reprises** : toute réponse autre que 2xx, une redirection (jamais suivie) ou un délai
                    dépassé (10 s) est un échec ; AuthSPE réessaie après 1 min, 5 min, 30 min, 2 h et 12 h, puis
                    abandonne. Le `jti` est le même à chaque essai : l'ignorer s'il a déjà été traité. L'ordre
                    d'arrivée n'est pas garanti.
                    """,
                RequestBody = new OpenApiRequestBody
                {
                    Required = true,
                    Content = new Dictionary<string, OpenApiMediaType>
                    {
                        ["application/secevent+jwt"] = new()
                        {
                            Schema = new OpenApiSchema
                            {
                                Type = JsonSchemaType.String,
                                Description = "JWT compact (en-tête.charge.signature), signé en RS256."
                            },
                            Example = JsonValue.Create("eyJhbGciOiJSUzI1NiIsImtpZCI6Ii4uLiIsInR5cCI6InNlY2V2ZW50K2p3dCJ9.eyJpc3MiOiIuLi4ifQ.c2lnbmF0dXJl")
                        }
                    }
                },
                Responses = new OpenApiResponses
                {
                    ["202"] = new OpenApiResponse
                    {
                        Description = "Avis reçu (tout code 2xx convient). Répondre vite, avant tout traitement long."
                    },
                    ["default"] = new OpenApiResponse
                    {
                        Description = "Échec : AuthSPE réessaiera plus tard."
                    }
                }
            }
        }
    };
}
