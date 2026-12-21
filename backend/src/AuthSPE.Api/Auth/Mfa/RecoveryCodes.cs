using System.Security.Cryptography;

namespace AuthSPE.Api.Auth.Mfa;

/// <summary>
/// Single-use recovery codes, shown once when MFA is first enabled: 80 random bits written as
/// XXXX-XXXX-XXXX-XXXX in Base32. At that entropy a plain SHA-256 is enough to store them.
/// </summary>
public static class RecoveryCodes
{
    public const int Count = 10;

    private const int CodeSizeBytes = 10;

    public static IReadOnlyList<string> Generate() =>
        Enumerable.Range(0, Count)
            .Select(_ => Format(Base32.Encode(RandomNumberGenerator.GetBytes(CodeSizeBytes))))
            .ToList();

    /// <summary>Case, spaces and dashes do not matter: "abcd efgh-…" hashes like "ABCD-EFGH-…".</summary>
    public static string Hash(string code) => OpaqueToken.Hash(Normalize(code));

    public static string Normalize(string code) =>
        new([.. code.Where(c => c is not (' ' or '-')).Select(char.ToUpperInvariant)]);

    private static string Format(string base32) =>
        string.Join('-', Enumerable.Range(0, base32.Length / 4).Select(i => base32.Substring(i * 4, 4)));
}
