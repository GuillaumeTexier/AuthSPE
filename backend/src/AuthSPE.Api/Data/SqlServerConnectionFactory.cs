using Microsoft.Data.SqlClient;

namespace AuthSPE.Api.Data;

public sealed class SqlServerConnectionFactory : ISqlConnectionFactory
{
    private readonly string _connectionString;

    public SqlServerConnectionFactory(IConfiguration configuration)
    {
        _connectionString = configuration.GetConnectionString("AuthSPE")
            ?? throw new InvalidOperationException(
                "Connection string 'ConnectionStrings:AuthSPE' is not configured. " +
                "Set it locally with 'dotnet user-secrets set \"ConnectionStrings:AuthSPE\" \"...\"', " +
                "or via the ConnectionStrings__AuthSPE environment variable in other environments. " +
                "It must never be hardcoded in appsettings*.json.");
    }

    public async Task<SqlConnection> CreateOpenConnectionAsync(CancellationToken cancellationToken = default)
    {
        var connection = new SqlConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        return connection;
    }
}
