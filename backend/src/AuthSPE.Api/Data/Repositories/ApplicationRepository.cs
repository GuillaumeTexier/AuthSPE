using System.Data;
using AuthSPE.Api.Models.Entities;
using Microsoft.Data.SqlClient;

namespace AuthSPE.Api.Data.Repositories;

public sealed class ApplicationRepository(ISqlConnectionFactory connectionFactory) : IApplicationRepository
{
    public async Task<Guid> CreateAsync(
        string name,
        string url,
        string clientId,
        string clientSecretHash,
        string? webhookUrl,
        bool allowUserApi,
        IReadOnlyList<string> redirectUris,
        CancellationToken cancellationToken)
    {
        var redirectUriTable = new DataTable();
        redirectUriTable.Columns.Add("RedirectUri", typeof(string));
        foreach (var uri in redirectUris)
        {
            redirectUriTable.Rows.Add(uri);
        }

        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Application_Create";

        command.Parameters.Add(new SqlParameter("@Name", SqlDbType.NVarChar, 200) { Value = name });
        command.Parameters.Add(new SqlParameter("@Url", SqlDbType.NVarChar, 500) { Value = url });
        command.Parameters.Add(new SqlParameter("@ClientId", SqlDbType.NVarChar, 100) { Value = clientId });
        command.Parameters.Add(new SqlParameter("@ClientSecretHash", SqlDbType.NVarChar, 500) { Value = clientSecretHash });
        command.Parameters.Add(new SqlParameter("@WebhookUrl", SqlDbType.NVarChar, 500) { Value = (object?)webhookUrl ?? DBNull.Value });
        command.Parameters.Add(new SqlParameter("@AllowUserApi", SqlDbType.Bit) { Value = allowUserApi });
        command.Parameters.Add(new SqlParameter("@RedirectUris", SqlDbType.Structured)
        {
            TypeName = "dbo.udt_RedirectUriList",
            Value = redirectUriTable
        });

        var applicationGuidParameter = new SqlParameter("@ApplicationGuid", SqlDbType.UniqueIdentifier)
        {
            Direction = ParameterDirection.Output
        };
        command.Parameters.Add(applicationGuidParameter);

        await command.ExecuteNonQueryAsync(cancellationToken);

        return (Guid)applicationGuidParameter.Value!;
    }

    public async Task<ApplicationEntity?> GetByGuidAsync(Guid applicationGuid, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Application_GetByGuid";
        command.Parameters.Add(new SqlParameter("@ApplicationGuid", SqlDbType.UniqueIdentifier) { Value = applicationGuid });

        return await ReadApplicationWithRedirectUrisAsync(command, cancellationToken);
    }

    public async Task<ApplicationEntity?> GetByClientIdAsync(string clientId, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Application_GetByClientId";
        command.Parameters.Add(new SqlParameter("@ClientId", SqlDbType.NVarChar, 100) { Value = clientId });

        return await ReadApplicationWithRedirectUrisAsync(command, cancellationToken);
    }

    /// <summary>Reads the two result sets of sp_Application_GetByGuid / sp_Application_GetByClientId.</summary>
    private static async Task<ApplicationEntity?> ReadApplicationWithRedirectUrisAsync(SqlCommand command, CancellationToken cancellationToken)
    {
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        var application = MapApplication(reader);

        if (await reader.NextResultAsync(cancellationToken))
        {
            var redirectUriOrdinal = reader.GetOrdinal("RedirectUri");
            while (await reader.ReadAsync(cancellationToken))
            {
                application.RedirectUris.Add(reader.GetString(redirectUriOrdinal));
            }
        }

        return application;
    }

    public async Task UpdateAsync(
        Guid applicationGuid,
        string name,
        string url,
        string? webhookUrl,
        bool isActive,
        bool allowUserApi,
        CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Application_Update";

        command.Parameters.Add(new SqlParameter("@ApplicationGuid", SqlDbType.UniqueIdentifier) { Value = applicationGuid });
        command.Parameters.Add(new SqlParameter("@Name", SqlDbType.NVarChar, 200) { Value = name });
        command.Parameters.Add(new SqlParameter("@Url", SqlDbType.NVarChar, 500) { Value = url });
        command.Parameters.Add(new SqlParameter("@WebhookUrl", SqlDbType.NVarChar, 500) { Value = (object?)webhookUrl ?? DBNull.Value });
        command.Parameters.Add(new SqlParameter("@IsActive", SqlDbType.Bit) { Value = isActive });
        command.Parameters.Add(new SqlParameter("@AllowUserApi", SqlDbType.Bit) { Value = allowUserApi });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task RegenerateSecretAsync(Guid applicationGuid, string newClientSecretHash, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Application_RegenerateSecret";

        command.Parameters.Add(new SqlParameter("@ApplicationGuid", SqlDbType.UniqueIdentifier) { Value = applicationGuid });
        command.Parameters.Add(new SqlParameter("@NewClientSecretHash", SqlDbType.NVarChar, 500) { Value = newClientSecretHash });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<ApplicationSecretEntity?> GetSecretByClientIdAsync(string clientId, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Application_GetSecretHashByClientId";
        command.Parameters.Add(new SqlParameter("@ClientId", SqlDbType.NVarChar, 100) { Value = clientId });

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new ApplicationSecretEntity
        {
            ApplicationGuid = reader.GetGuid(reader.GetOrdinal("ApplicationGuid")),
            ClientId = reader.GetString(reader.GetOrdinal("ClientId")),
            ClientSecretHash = reader.GetString(reader.GetOrdinal("ClientSecretHash")),
            IsActive = reader.GetBoolean(reader.GetOrdinal("IsActive")),
            AllowUserApi = reader.GetBoolean(reader.GetOrdinal("AllowUserApi"))
        };
    }

    public async Task<IReadOnlyList<ApplicationEntity>> SearchAsync(
        string? nameFilter,
        bool? isActive,
        int pageNumber,
        int pageSize,
        CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Application_Search";

        command.Parameters.Add(new SqlParameter("@NameFilter", SqlDbType.NVarChar, 200) { Value = (object?)nameFilter ?? DBNull.Value });
        command.Parameters.Add(new SqlParameter("@IsActive", SqlDbType.Bit) { Value = (object?)isActive ?? DBNull.Value });
        command.Parameters.Add(new SqlParameter("@PageNumber", SqlDbType.Int) { Value = pageNumber });
        command.Parameters.Add(new SqlParameter("@PageSize", SqlDbType.Int) { Value = pageSize });

        var results = new List<ApplicationEntity>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            results.Add(MapApplication(reader));
        }

        return results;
    }

    public async Task DeleteAsync(Guid applicationGuid, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_Application_Delete";
        command.Parameters.Add(new SqlParameter("@ApplicationGuid", SqlDbType.UniqueIdentifier) { Value = applicationGuid });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static ApplicationEntity MapApplication(SqlDataReader reader)
    {
        return new ApplicationEntity
        {
            ApplicationId = reader.GetInt32(reader.GetOrdinal("ApplicationId")),
            ApplicationGuid = reader.GetGuid(reader.GetOrdinal("ApplicationGuid")),
            Name = reader.GetString(reader.GetOrdinal("Name")),
            Url = reader.GetString(reader.GetOrdinal("Url")),
            ClientId = reader.GetString(reader.GetOrdinal("ClientId")),
            WebhookUrl = reader.IsDBNull(reader.GetOrdinal("WebhookUrl")) ? null : reader.GetString(reader.GetOrdinal("WebhookUrl")),
            IsActive = reader.GetBoolean(reader.GetOrdinal("IsActive")),
            AllowUserApi = reader.GetBoolean(reader.GetOrdinal("AllowUserApi")),
            CreatedAtUtc = reader.GetDateTime(reader.GetOrdinal("CreatedAtUtc")),
            ModifiedAtUtc = reader.IsDBNull(reader.GetOrdinal("ModifiedAtUtc")) ? null : reader.GetDateTime(reader.GetOrdinal("ModifiedAtUtc"))
        };
    }
}
