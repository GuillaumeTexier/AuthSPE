using System.Security.Cryptography;

namespace AuthSPE.Api.Auth.Mfa;

/// <summary>
/// Encrypts TOTP secrets at rest with AES-256-GCM. The server must read them back in clear to
/// check codes, so they cannot be hashed; a database leak without the key file reveals nothing.
/// Stored format: nonce (12 bytes) | tag (16 bytes) | ciphertext.
/// </summary>
public sealed class MfaSecretProtector
{
    public const int KeySizeBytes = 32;

    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly byte[] _key;

    public MfaSecretProtector(byte[] key)
    {
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException($"The MFA encryption key must be {KeySizeBytes} bytes long.", nameof(key));
        }

        _key = key;
    }

    public byte[] Protect(ReadOnlySpan<byte> plaintext)
    {
        var output = new byte[NonceSize + TagSize + plaintext.Length];
        var nonce = output.AsSpan(0, NonceSize);
        var tag = output.AsSpan(NonceSize, TagSize);
        var ciphertext = output.AsSpan(NonceSize + TagSize);

        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(_key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);
        return output;
    }

    /// <exception cref="CryptographicException">The data was altered or encrypted with another key.</exception>
    public byte[] Unprotect(ReadOnlySpan<byte> protectedData)
    {
        if (protectedData.Length < NonceSize + TagSize)
        {
            throw new CryptographicException("Protected MFA secret is too short.");
        }

        var plaintext = new byte[protectedData.Length - NonceSize - TagSize];
        using var aes = new AesGcm(_key, TagSize);
        aes.Decrypt(
            protectedData[..NonceSize],
            protectedData[(NonceSize + TagSize)..],
            protectedData.Slice(NonceSize, TagSize),
            plaintext);
        return plaintext;
    }

    /// <summary>
    /// Loads the raw 32-byte key from <paramref name="path"/>. In development the file is created
    /// when missing; elsewhere a missing key is a configuration error.
    /// </summary>
    public static MfaSecretProtector LoadOrCreate(string path, bool createIfMissing)
    {
        if (File.Exists(path))
        {
            var key = File.ReadAllBytes(path);
            if (key.Length != KeySizeBytes)
            {
                throw new InvalidOperationException(
                    $"MFA encryption key at '{path}' must contain exactly {KeySizeBytes} raw bytes " +
                    "(e.g. 'openssl rand -out mfa-encryption.key 32').");
            }

            return new MfaSecretProtector(key);
        }

        if (!createIfMissing)
        {
            throw new InvalidOperationException(
                $"MFA encryption key not found at '{path}'. Generate it once with " +
                "'openssl rand -out mfa-encryption.key 32' and point Mfa:EncryptionKeyPath to it. " +
                "Never commit this file, and keep it: losing it disables every TOTP already set up.");
        }

        var created = RandomNumberGenerator.GetBytes(KeySizeBytes);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        File.WriteAllBytes(path, created);
        return new MfaSecretProtector(created);
    }
}
