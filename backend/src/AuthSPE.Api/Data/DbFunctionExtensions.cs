using Npgsql;

namespace AuthSPE.Api.Data;

/// <summary>
/// Calls the database functions (sp_*). They are functions, not procedures, so they are queried with
/// SELECT: Npgsql's CommandType.StoredProcedure would emit a CALL.
/// </summary>
public static class DbFunctionExtensions
{
    public static async Task ExecuteFunctionAsync(
        this IDbConnectionFactory connectionFactory,
        string function,
        CancellationToken cancellationToken,
        params NpgsqlParameter[] parameters)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, function, parameters);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    /// <summary>For functions returning a single value; default when it is NULL.</summary>
    public static async Task<T?> ExecuteScalarFunctionAsync<T>(
        this IDbConnectionFactory connectionFactory,
        string function,
        CancellationToken cancellationToken,
        params NpgsqlParameter[] parameters)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, function, parameters);
        var result = await command.ExecuteScalarAsync(cancellationToken);
        return result is null or DBNull ? default : (T)result;
    }

    public static async Task<IReadOnlyList<T>> QueryFunctionAsync<T>(
        this IDbConnectionFactory connectionFactory,
        string function,
        Func<NpgsqlDataReader, T> map,
        CancellationToken cancellationToken,
        params NpgsqlParameter[] parameters)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = CreateCommand(connection, function, parameters);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        var results = new List<T>();
        while (await reader.ReadAsync(cancellationToken))
        {
            results.Add(map(reader));
        }

        return results;
    }

    /// <summary>The first row, or null when there is none.</summary>
    public static async Task<T?> QueryFirstFunctionAsync<T>(
        this IDbConnectionFactory connectionFactory,
        string function,
        Func<NpgsqlDataReader, T> map,
        CancellationToken cancellationToken,
        params NpgsqlParameter[] parameters)
        where T : class
    {
        var results = await connectionFactory.QueryFunctionAsync(function, map, cancellationToken, parameters);
        return results.Count > 0 ? results[0] : null;
    }

    /// <summary>A column's value; null (for a nullable type) when it is NULL.</summary>
    public static T Get<T>(this NpgsqlDataReader reader, string column)
    {
        var ordinal = reader.GetOrdinal(column);
        return default(T) is null && reader.IsDBNull(ordinal) ? default! : reader.GetFieldValue<T>(ordinal);
    }

    private static NpgsqlCommand CreateCommand(NpgsqlConnection connection, string function, NpgsqlParameter[] parameters)
    {
        var command = connection.CreateCommand();
        var arguments = string.Join(", ", parameters.Select(p => $"{p.ParameterName} => @{p.ParameterName}"));
        command.CommandText = $"SELECT * FROM {function}({arguments})";
        command.Parameters.AddRange(parameters);
        return command;
    }
}
