namespace AuthSPE.Api.Auth;

/// <summary>"Jwt" section of the configuration. Holds no secret: the signing key lives in a PEM file.</summary>
public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    /// <summary>Public base URL of AuthSPE (e.g. https://auth.stadepoitevin-escrime.fr), used as "iss".</summary>
    public string Issuer { get; set; } = string.Empty;

    public int SessionLifetimeMinutes { get; set; } = 480;

    public int AccessTokenLifetimeMinutes { get; set; } = 15;

    public int AuthorizationCodeLifetimeSeconds { get; set; } = 60;

    /// <summary>RSA private key (PEM). Relative paths are resolved against the content root.</summary>
    public string SigningKeyPath { get; set; } = "App_Data/keys/signing-key.pem";
}
