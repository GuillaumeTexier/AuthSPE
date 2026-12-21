namespace AuthSPE.Api.Auth.Mfa;

/// <summary>"Mfa" section of the configuration. Holds no secret: the encryption key lives in a file.</summary>
public sealed class MfaOptions
{
    public const string SectionName = "Mfa";

    /// <summary>Raw 32-byte AES key encrypting TOTP secrets. Relative paths are resolved against the content root.</summary>
    public string EncryptionKeyPath { get; set; } = "App_Data/keys/mfa-encryption.key";

    /// <summary>Name shown next to the account in authenticator apps.</summary>
    public string TotpIssuer { get; set; } = "Stade Poitevin Escrime";

    /// <summary>Time allowed between the password and the second factor.</summary>
    public int LoginChallengeLifetimeSeconds { get; set; } = 300;

    /// <summary>Wrong second-factor attempts after which the pending login is void.</summary>
    public int MaxAttempts { get; set; } = 5;

    /// <summary>Time allowed to answer a WebAuthn registration prompt.</summary>
    public int RegistrationLifetimeSeconds { get; set; } = 300;
}
