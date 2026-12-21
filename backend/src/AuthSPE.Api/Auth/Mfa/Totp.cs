using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace AuthSPE.Api.Auth.Mfa;

/// <summary>
/// TOTP (RFC 6238) as implemented by common authenticator apps: HMAC-SHA1, 30-second steps,
/// 6 digits. One step of clock drift is tolerated either way.
/// </summary>
public static class Totp
{
    public const int StepSeconds = 30;
    public const int Digits = 6;
    public const int SecretSizeBytes = 20;

    /// <summary>Steps accepted on each side of the current one.</summary>
    private const int Window = 1;

    public static byte[] GenerateSecret() => RandomNumberGenerator.GetBytes(SecretSizeBytes);

    public static long GetStep(DateTimeOffset time) => time.ToUnixTimeSeconds() / StepSeconds;

    /// <summary>The code for a given time step, left-padded to <paramref name="digits"/> digits.</summary>
    public static string ComputeCode(byte[] secret, long step, int digits = Digits)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);

        Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
        HMACSHA1.HashData(secret, counter, hash);

        // Dynamic truncation (RFC 4226 §5.3).
        var offset = hash[^1] & 0x0F;
        var binary = (BinaryPrimitives.ReadInt32BigEndian(hash[offset..]) & 0x7FFFFFFF) % (int)Math.Pow(10, digits);
        return binary.ToString(System.Globalization.CultureInfo.InvariantCulture).PadLeft(digits, '0');
    }

    /// <summary>
    /// Checks <paramref name="code"/> against the steps around <paramref name="now"/>. On success,
    /// <paramref name="matchedStep"/> is the step that matched: the caller must refuse any step not
    /// strictly greater than the last one accepted (replay).
    /// </summary>
    public static bool TryVerify(byte[] secret, string? code, DateTimeOffset now, out long matchedStep)
    {
        matchedStep = 0;
        var normalized = code?.Replace(" ", string.Empty, StringComparison.Ordinal);
        if (normalized is null || normalized.Length != Digits || !normalized.All(char.IsAsciiDigit))
        {
            return false;
        }

        var expected = Encoding.ASCII.GetBytes(normalized);
        var currentStep = GetStep(now);
        var found = false;

        // Every candidate is computed and compared, in constant time, whatever matches first.
        for (var step = currentStep - Window; step <= currentStep + Window; step++)
        {
            var candidate = Encoding.ASCII.GetBytes(ComputeCode(secret, step));
            if (CryptographicOperations.FixedTimeEquals(candidate, expected) && !found)
            {
                found = true;
                matchedStep = step;
            }
        }

        return found;
    }

    /// <summary>otpauth:// URI (Key Uri Format) scanned by authenticator apps.</summary>
    public static string BuildUri(string issuer, string accountName, byte[] secret)
    {
        var label = Uri.EscapeDataString($"{issuer}:{accountName}");
        return $"otpauth://totp/{label}?secret={Base32.Encode(secret)}&issuer={Uri.EscapeDataString(issuer)}" +
               $"&algorithm=SHA1&digits={Digits}&period={StepSeconds}";
    }
}
