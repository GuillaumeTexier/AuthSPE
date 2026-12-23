namespace AuthSPE.Api.Auth;

public static class AuthConstants
{
    /// <summary>AuthSPE's own SSO session: opaque token in an HttpOnly cookie, checked against the sessions table.</summary>
    public const string SessionScheme = "Session";

    /// <summary>Client application token (client_credentials) in the Authorization header.</summary>
    public const string ClientBearerScheme = "ClientBearer";

    /// <summary>User access token issued to a client application (authorization_code), for /oauth/userinfo.</summary>
    public const string UserAccessScheme = "UserAccess";

    public const string AdminPolicy = "Admin";
    public const string AdminOrUserApiPolicy = "AdminOrUserApi";
    public const string SessionPolicy = "Session";
    public const string UserInfoPolicy = "UserInfo";

    /// <summary>Per-IP limit on endpoints that check a password or a client secret.</summary>
    public const string AuthRateLimitPolicy = "auth";

    /// <summary>Per-IP limit on the second login step.</summary>
    public const string MfaRateLimitPolicy = "mfa";

    /// <summary>__Host- prefix: Secure, Path=/ and no Domain are enforced by the browser.</summary>
    public const string SessionCookieName = "__Host-authspe_session";

    public const string ApiAudience = "authspe-api";

    public static class Claims
    {
        public const string Subject = "sub";
        public const string TokenUse = "token_use";
        public const string ClientId = "client_id";
        public const string Email = "email";

        /// <summary>The login (OpenID Connect name). It may change: applications rely on "sub".</summary>
        public const string PreferredUserName = "preferred_username";

        public const string GivenName = "given_name";
        public const string FamilyName = "family_name";
        public const string Licence = "licence";

        /// <summary>Added at validation time from the database, never written into a token.</summary>
        public const string IsAdmin = "is_admin";
    }

    /// <summary>
    /// Value of the token_use claim. Each scheme accepts a single kind, so a token issued for
    /// one purpose can never be replayed for another, even when audiences happen to collide.
    /// "session" is only ever set by SessionAuthenticationHandler, never written into a JWT.
    /// </summary>
    public static class TokenUses
    {
        public const string Session = "session";
        public const string User = "user";
        public const string Client = "client";

        /// <summary>Webhook notification (Security Event Token): accepted by no scheme.</summary>
        public const string Webhook = "webhook";
    }
}
