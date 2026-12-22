using Npgsql;
using NpgsqlTypes;

namespace AuthSPE.Api.Data;

/// <summary>Typed parameters of the database functions, named like the functions' own (p_*).</summary>
public static class DbParam
{
    /// <summary>
    /// Text cut to the column's length (PostgreSQL would refuse a longer one). U+0000, which PostgreSQL
    /// cannot store, becomes U+FFFD.
    /// </summary>
    public static NpgsqlParameter Text(string name, string? value, int? maxLength = null) =>
        Create(name, NpgsqlDbType.Text, value is null ? null : Clean(value, maxLength));

    public static NpgsqlParameter TextArray(string name, IEnumerable<string> values, int maxLength) =>
        Create(name, NpgsqlDbType.Array | NpgsqlDbType.Text, values.Select(value => Clean(value, maxLength)).ToArray());

    public static NpgsqlParameter Uuid(string name, Guid? value) => Create(name, NpgsqlDbType.Uuid, value);

    public static NpgsqlParameter Boolean(string name, bool? value) => Create(name, NpgsqlDbType.Boolean, value);

    public static NpgsqlParameter Integer(string name, int? value) => Create(name, NpgsqlDbType.Integer, value);

    public static NpgsqlParameter BigInt(string name, long? value) => Create(name, NpgsqlDbType.Bigint, value);

    public static NpgsqlParameter Bytes(string name, byte[] value) => Create(name, NpgsqlDbType.Bytea, value);

    private static NpgsqlParameter Create(string name, NpgsqlDbType type, object? value) =>
        new(name, type) { Value = value ?? DBNull.Value };

    private static string Clean(string value, int? maxLength)
    {
        if (maxLength is { } length && value.Length > length)
        {
            // Never cuts a surrogate pair in two.
            value = value[..(char.IsHighSurrogate(value[length - 1]) ? length - 1 : length)];
        }

        return value.Replace('\0', '\uFFFD');
    }
}
