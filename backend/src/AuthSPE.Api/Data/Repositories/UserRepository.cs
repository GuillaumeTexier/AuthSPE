using System.Data;
using AuthSPE.Api.Models.Entities;
using Microsoft.Data.SqlClient;

namespace AuthSPE.Api.Data.Repositories;

public sealed class UserRepository(ISqlConnectionFactory connectionFactory) : IUserRepository
{
    public async Task<Guid> CreateAsync(
        string firstName,
        string lastName,
        string? licenceNumber,
        string email,
        string passwordHash,
        string passwordAlgorithm,
        CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_User_Create";

        command.Parameters.Add(new SqlParameter("@FirstName", SqlDbType.NVarChar, 100) { Value = firstName });
        command.Parameters.Add(new SqlParameter("@LastName", SqlDbType.NVarChar, 100) { Value = lastName });
        command.Parameters.Add(new SqlParameter("@LicenceNumber", SqlDbType.NVarChar, 50) { Value = (object?)licenceNumber ?? DBNull.Value });
        command.Parameters.Add(new SqlParameter("@Email", SqlDbType.NVarChar, 256) { Value = email });
        command.Parameters.Add(new SqlParameter("@PasswordHash", SqlDbType.NVarChar, 500) { Value = passwordHash });
        command.Parameters.Add(new SqlParameter("@PasswordAlgorithm", SqlDbType.NVarChar, 50) { Value = passwordAlgorithm });

        var userGuidParameter = new SqlParameter("@UserGuid", SqlDbType.UniqueIdentifier)
        {
            Direction = ParameterDirection.Output
        };
        command.Parameters.Add(userGuidParameter);

        await command.ExecuteNonQueryAsync(cancellationToken);

        return (Guid)userGuidParameter.Value!;
    }

    public async Task<UserEntity?> GetByGuidAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_User_GetByGuid";
        command.Parameters.Add(new SqlParameter("@UserGuid", SqlDbType.UniqueIdentifier) { Value = userGuid });

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        return await reader.ReadAsync(cancellationToken) ? MapUser(reader) : null;
    }

    public async Task<UserAuthEntity?> GetByEmailForAuthAsync(string email, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_User_GetByEmailForAuth";
        command.Parameters.Add(new SqlParameter("@Email", SqlDbType.NVarChar, 256) { Value = email });

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return new UserAuthEntity
        {
            UserId = reader.GetInt32(reader.GetOrdinal("UserId")),
            UserGuid = reader.GetGuid(reader.GetOrdinal("UserGuid")),
            FirstName = reader.GetString(reader.GetOrdinal("FirstName")),
            LastName = reader.GetString(reader.GetOrdinal("LastName")),
            Email = reader.GetString(reader.GetOrdinal("Email")),
            PasswordHash = reader.GetString(reader.GetOrdinal("PasswordHash")),
            PasswordAlgorithm = reader.GetString(reader.GetOrdinal("PasswordAlgorithm")),
            IsActive = reader.GetBoolean(reader.GetOrdinal("IsActive")),
            IsAdmin = reader.GetBoolean(reader.GetOrdinal("IsAdmin"))
        };
    }

    public async Task UpdateAsync(
        Guid userGuid,
        string firstName,
        string lastName,
        string? licenceNumber,
        string email,
        bool isActive,
        CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_User_Update";

        command.Parameters.Add(new SqlParameter("@UserGuid", SqlDbType.UniqueIdentifier) { Value = userGuid });
        command.Parameters.Add(new SqlParameter("@FirstName", SqlDbType.NVarChar, 100) { Value = firstName });
        command.Parameters.Add(new SqlParameter("@LastName", SqlDbType.NVarChar, 100) { Value = lastName });
        command.Parameters.Add(new SqlParameter("@LicenceNumber", SqlDbType.NVarChar, 50) { Value = (object?)licenceNumber ?? DBNull.Value });
        command.Parameters.Add(new SqlParameter("@Email", SqlDbType.NVarChar, 256) { Value = email });
        command.Parameters.Add(new SqlParameter("@IsActive", SqlDbType.Bit) { Value = isActive });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task UpdatePasswordAsync(Guid userGuid, string passwordHash, string passwordAlgorithm, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_User_UpdatePassword";

        command.Parameters.Add(new SqlParameter("@UserGuid", SqlDbType.UniqueIdentifier) { Value = userGuid });
        command.Parameters.Add(new SqlParameter("@PasswordHash", SqlDbType.NVarChar, 500) { Value = passwordHash });
        command.Parameters.Add(new SqlParameter("@PasswordAlgorithm", SqlDbType.NVarChar, 50) { Value = passwordAlgorithm });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task SetAdminAsync(Guid userGuid, bool isAdmin, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_User_SetAdmin";

        command.Parameters.Add(new SqlParameter("@UserGuid", SqlDbType.UniqueIdentifier) { Value = userGuid });
        command.Parameters.Add(new SqlParameter("@IsAdmin", SqlDbType.Bit) { Value = isAdmin });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<UserEntity>> SearchAsync(
        string? searchText,
        bool? isActive,
        int pageNumber,
        int pageSize,
        CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_User_Search";

        command.Parameters.Add(new SqlParameter("@SearchText", SqlDbType.NVarChar, 200) { Value = (object?)searchText ?? DBNull.Value });
        command.Parameters.Add(new SqlParameter("@IsActive", SqlDbType.Bit) { Value = (object?)isActive ?? DBNull.Value });
        command.Parameters.Add(new SqlParameter("@PageNumber", SqlDbType.Int) { Value = pageNumber });
        command.Parameters.Add(new SqlParameter("@PageSize", SqlDbType.Int) { Value = pageSize });

        var results = new List<UserEntity>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            results.Add(MapUser(reader));
        }

        return results;
    }

    public async Task DeleteAsync(Guid userGuid, CancellationToken cancellationToken)
    {
        await using var connection = await connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandType = CommandType.StoredProcedure;
        command.CommandText = "dbo.sp_User_Delete";
        command.Parameters.Add(new SqlParameter("@UserGuid", SqlDbType.UniqueIdentifier) { Value = userGuid });

        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static UserEntity MapUser(SqlDataReader reader)
    {
        return new UserEntity
        {
            UserId = reader.GetInt32(reader.GetOrdinal("UserId")),
            UserGuid = reader.GetGuid(reader.GetOrdinal("UserGuid")),
            FirstName = reader.GetString(reader.GetOrdinal("FirstName")),
            LastName = reader.GetString(reader.GetOrdinal("LastName")),
            LicenceNumber = reader.IsDBNull(reader.GetOrdinal("LicenceNumber")) ? null : reader.GetString(reader.GetOrdinal("LicenceNumber")),
            Email = reader.GetString(reader.GetOrdinal("Email")),
            IsActive = reader.GetBoolean(reader.GetOrdinal("IsActive")),
            IsAdmin = reader.GetBoolean(reader.GetOrdinal("IsAdmin")),
            MfaEnabled = reader.GetBoolean(reader.GetOrdinal("MfaEnabled")),
            CreatedAtUtc = reader.GetDateTime(reader.GetOrdinal("CreatedAtUtc")),
            ModifiedAtUtc = reader.IsDBNull(reader.GetOrdinal("ModifiedAtUtc")) ? null : reader.GetDateTime(reader.GetOrdinal("ModifiedAtUtc"))
        };
    }
}
