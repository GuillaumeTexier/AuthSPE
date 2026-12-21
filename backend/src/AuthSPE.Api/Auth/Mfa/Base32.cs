using System.Text;

namespace AuthSPE.Api.Auth.Mfa;

/// <summary>
/// Base32 (RFC 4648 §6, alphabet A–Z 2–7), the encoding authenticator apps expect for TOTP
/// secrets. Encodes without padding; decoding ignores case, spaces, dashes and padding.
/// </summary>
public static class Base32
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string Encode(ReadOnlySpan<byte> data)
    {
        var output = new StringBuilder((data.Length * 8 + 4) / 5);
        var buffer = 0;
        var bitsInBuffer = 0;

        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bitsInBuffer += 8;
            while (bitsInBuffer >= 5)
            {
                output.Append(Alphabet[(buffer >> (bitsInBuffer - 5)) & 31]);
                bitsInBuffer -= 5;
            }
        }

        if (bitsInBuffer > 0)
        {
            output.Append(Alphabet[(buffer << (5 - bitsInBuffer)) & 31]);
        }

        return output.ToString();
    }

    /// <summary>Returns false (and an empty array) when <paramref name="text"/> holds a character outside the alphabet.</summary>
    public static bool TryDecode(string text, out byte[] data)
    {
        var output = new List<byte>(text.Length * 5 / 8);
        var buffer = 0;
        var bitsInBuffer = 0;

        foreach (var c in text)
        {
            if (c is ' ' or '-' or '=')
            {
                continue;
            }

            var value = Alphabet.IndexOf(char.ToUpperInvariant(c));
            if (value < 0)
            {
                data = [];
                return false;
            }

            buffer = (buffer << 5) | value;
            bitsInBuffer += 5;
            if (bitsInBuffer >= 8)
            {
                output.Add((byte)(buffer >> (bitsInBuffer - 8)));
                bitsInBuffer -= 8;
            }
        }

        data = [.. output];
        return true;
    }
}
