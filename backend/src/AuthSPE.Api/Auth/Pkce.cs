using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace AuthSPE.Api.Auth;

/// <summary>PKCE (RFC 7636). Only S256 is accepted: "plain" offers no protection against code interception.</summary>
public static class Pkce
{
    public const string S256 = "S256";

    public static bool IsSupportedMethod(string? method) => string.Equals(method, S256, StringComparison.Ordinal);

    /// <summary>An S256 challenge is the base64url (no padding) of a SHA-256 hash: exactly 43 characters.</summary>
    public static bool IsValidChallenge(string? challenge) =>
        challenge is { Length: 43 } && challenge.All(IsBase64UrlChar);

    /// <summary>RFC 7636 §4.1: 43 to 128 characters from [A-Z a-z 0-9 - . _ ~].</summary>
    public static bool IsValidVerifier(string? verifier) =>
        verifier is { Length: >= 43 and <= 128 } && verifier.All(IsUnreservedChar);

    public static string ComputeChallenge(string verifier) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    /// <summary>Checks a code_verifier against the stored S256 challenge, in constant time.</summary>
    public static bool Verify(string? verifier, string challenge)
    {
        if (!IsValidVerifier(verifier) || !IsValidChallenge(challenge))
        {
            return false;
        }

        var computed = Encoding.ASCII.GetBytes(ComputeChallenge(verifier!));
        var expected = Encoding.ASCII.GetBytes(challenge);
        return CryptographicOperations.FixedTimeEquals(computed, expected);
    }

    private static bool IsBase64UrlChar(char c) => char.IsAsciiLetterOrDigit(c) || c is '-' or '_';

    private static bool IsUnreservedChar(char c) => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~';
}
