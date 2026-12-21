using Microsoft.Data.SqlClient;

namespace AuthSPE.Api.Data;

public interface ISqlConnectionFactory
{
    Task<SqlConnection> CreateOpenConnectionAsync(CancellationToken cancellationToken = default);
}
