using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace AuthSPE.Api.Auth;

/// <summary>
/// Holds the RSA key that signs every JWT (RS256). Client applications verify tokens with the
/// public part, published at /.well-known/jwks.json. The key id ("kid") is the RFC 7638 thumbprint.
/// </summary>
public sealed class SigningKeyProvider
{
    public const string Algorithm = SecurityAlgorithms.RsaSha256;

    public SigningKeyProvider(RSA rsa)
    {
        var publicParameters = rsa.ExportParameters(includePrivateParameters: false);
        Modulus = publicParameters.Modulus!;
        Exponent = publicParameters.Exponent!;

        var publicJwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(publicParameters));
        KeyId = Base64UrlEncoder.Encode(publicJwk.ComputeJwkThumbprint());

        PrivateKey = new RsaSecurityKey(rsa) { KeyId = KeyId };
        PublicKey = new RsaSecurityKey(publicParameters) { KeyId = KeyId };
        SigningCredentials = new SigningCredentials(PrivateKey, Algorithm);
    }

    public string KeyId { get; }

    public RsaSecurityKey PrivateKey { get; }

    public RsaSecurityKey PublicKey { get; }

    public SigningCredentials SigningCredentials { get; }

    public byte[] Modulus { get; }

    public byte[] Exponent { get; }

    /// <summary>
    /// Loads the PEM key at <paramref name="path"/>. When it does not exist and
    /// <paramref name="createIfMissing"/> is set (development only), generates a new one there.
    /// </summary>
    public static SigningKeyProvider LoadOrCreate(string path, bool createIfMissing)
    {
        if (File.Exists(path))
        {
            var existing = RSA.Create();
            existing.ImportFromPem(File.ReadAllText(path));
            return new SigningKeyProvider(existing);
        }

        if (!createIfMissing)
        {
            throw new InvalidOperationException(
                $"JWT signing key not found at '{path}'. Generate an RSA key (e.g. 'openssl genpkey -algorithm RSA " +
                "-pkeyopt rsa_keygen_bits:3072') and point Jwt:SigningKeyPath to it. Never commit this file.");
        }

        var rsa = RSA.Create(3072);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        File.WriteAllText(path, rsa.ExportPkcs8PrivateKeyPem());
        return new SigningKeyProvider(rsa);
    }
}
