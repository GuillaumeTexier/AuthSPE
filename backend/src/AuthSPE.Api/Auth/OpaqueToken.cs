using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace AuthSPE.Api.Auth;

/// <summary>
/// Random bearer values held by a browser or a client (authorization codes, session cookies).
/// Only their SHA-256 hash is ever stored in the database.
/// </summary>
public static class OpaqueToken
{
    /// <summary>256 random bits, base64url-encoded (43 characters, URL- and cookie-safe).</summary>
    public static string Generate() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    /// <summary>Lowercase hexadecimal SHA-256 (64 characters), as stored in CHAR(64) columns.</summary>
    public static string Hash(string token) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(token)));
}
