using Npgsql;

namespace AuthSPE.Api.Data;

/// <summary>Singleton: its data source holds the connection pool.</summary>
public sealed class NpgsqlConnectionFactory : IDbConnectionFactory, IDisposable, IAsyncDisposable
{
    private readonly NpgsqlDataSource _dataSource;

    public NpgsqlConnectionFactory(IConfiguration configuration)
    {
        var connectionString = configuration.GetConnectionString("AuthSPE")
            ?? throw new InvalidOperationException(
                "Connection string 'ConnectionStrings:AuthSPE' is not configured. " +
                "Set it locally with 'dotnet user-secrets set \"ConnectionStrings:AuthSPE\" \"...\"', " +
                "or via the ConnectionStrings__AuthSPE environment variable in other environments. " +
                "It must never be hardcoded in appsettings*.json.");

        _dataSource = NpgsqlDataSource.Create(connectionString);
    }

    public async Task<NpgsqlConnection> CreateOpenConnectionAsync(CancellationToken cancellationToken = default) =>
        await _dataSource.OpenConnectionAsync(cancellationToken);

    public void Dispose() => _dataSource.Dispose();

    public ValueTask DisposeAsync() => _dataSource.DisposeAsync();
}
