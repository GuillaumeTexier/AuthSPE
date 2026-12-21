namespace AuthSPE.Api.OpenApi;

/// <summary>
/// Sections of the API reference, in display order, with their descriptions (French: the reference
/// is written for the developers of the club's applications, like the README).
/// </summary>
public static class ApiTags
{
    public const string OAuth = "OAuth 2.0";
    public const string Discovery = "Découverte";
    public const string Users = "Utilisateurs";
    public const string Applications = "Applications";
    public const string Login = "Connexion (pages AuthSPE)";
    public const string Account = "Mon compte (pages AuthSPE)";

    public static readonly IReadOnlyList<(string Name, string Description)> All =
    [
        (OAuth,
            "Connexion des utilisateurs dans une application (Authorization Code + PKCE S256 obligatoire) et jetons " +
            "d'application (`client_credentials`) pour l'API utilisateurs."),
        (Discovery,
            "Documents publics pour configurer une bibliothèque OAuth : métadonnées du serveur et clé publique de signature."),
        (Users,
            "Recherche, création et modification des utilisateurs. Accessible aux administrateurs (session) et aux " +
            "applications cochées « Autoriser l'API utilisateurs » (jeton `client_credentials`). Mot de passe, droits " +
            "d'administrateur, MFA et désactivation : administrateurs seulement."),
        (Applications,
            "Gestion des applications clientes et suivi de leurs webhooks. Administrateurs seulement."),
        (Login,
            "Utilisés par la page de connexion d'AuthSPE pour ouvrir la session SSO (cookie). Une application cliente " +
            "ne les appelle pas : elle passe par `/oauth/authorize`."),
        (Account,
            "Utilisés par la page « Mon compte » d'AuthSPE : l'utilisateur connecté gère ses seconds facteurs.")
    ];
}
