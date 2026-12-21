-- Never selects PasswordHash: only sp_User_GetByEmailForAuth (internal use) may read it.
CREATE OR ALTER VIEW dbo.vw_Users
AS
    SELECT
        UserId,
        UserGuid,
        LastName,
        FirstName,
        LicenceNumber,
        Email,
        IsActive,
        CreatedAtUtc,
        ModifiedAtUtc
    FROM dbo.Users;
GO
