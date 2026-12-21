CREATE OR ALTER PROCEDURE dbo.sp_User_Create
    @FirstName         NVARCHAR(100),
    @LastName          NVARCHAR(100),
    @LicenceNumber     NVARCHAR(50) = NULL,
    @Email             NVARCHAR(256),
    @PasswordHash      NVARCHAR(500),
    @PasswordAlgorithm NVARCHAR(50),
    @UserGuid          UNIQUEIDENTIFIER OUTPUT
AS
BEGIN
    SET NOCOUNT ON;

    INSERT INTO dbo.Users (FirstName, LastName, LicenceNumber, Email, PasswordHash, PasswordAlgorithm)
    VALUES (@FirstName, @LastName, @LicenceNumber, @Email, @PasswordHash, @PasswordAlgorithm);

    SELECT @UserGuid = UserGuid FROM dbo.Users WHERE UserId = SCOPE_IDENTITY();
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_User_GetByGuid
    @UserGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    SELECT * FROM dbo.vw_Users WHERE UserGuid = @UserGuid;
END
GO

-- Internal use only (login in Phase 1, token issuance in Phase 2): the only proc that returns PasswordHash.
CREATE OR ALTER PROCEDURE dbo.sp_User_GetByEmailForAuth
    @Email NVARCHAR(256)
AS
BEGIN
    SET NOCOUNT ON;

    SELECT UserId, UserGuid, FirstName, LastName, Email, PasswordHash, PasswordAlgorithm, IsActive
    FROM dbo.Users
    WHERE Email = @Email;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_User_Update
    @UserGuid      UNIQUEIDENTIFIER,
    @FirstName     NVARCHAR(100),
    @LastName      NVARCHAR(100),
    @LicenceNumber NVARCHAR(50) = NULL,
    @Email         NVARCHAR(256),
    @IsActive      BIT
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.Users
    SET FirstName = @FirstName,
        LastName = @LastName,
        LicenceNumber = @LicenceNumber,
        Email = @Email,
        IsActive = @IsActive,
        ModifiedAtUtc = SYSUTCDATETIME()
    WHERE UserGuid = @UserGuid;
END
GO

-- Deliberately separate from sp_User_Update: changing a password is a distinct, sensitive action.
CREATE OR ALTER PROCEDURE dbo.sp_User_UpdatePassword
    @UserGuid          UNIQUEIDENTIFIER,
    @PasswordHash      NVARCHAR(500),
    @PasswordAlgorithm NVARCHAR(50)
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.Users
    SET PasswordHash = @PasswordHash,
        PasswordAlgorithm = @PasswordAlgorithm,
        ModifiedAtUtc = SYSUTCDATETIME()
    WHERE UserGuid = @UserGuid;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_User_Search
    @SearchText NVARCHAR(200) = NULL,
    @IsActive   BIT = NULL,
    @PageNumber INT = 1,
    @PageSize   INT = 50
AS
BEGIN
    SET NOCOUNT ON;

    SELECT *
    FROM dbo.vw_Users
    WHERE (@SearchText IS NULL
           OR LastName LIKE '%' + @SearchText + '%'
           OR FirstName LIKE '%' + @SearchText + '%'
           OR Email LIKE '%' + @SearchText + '%'
           OR LicenceNumber LIKE '%' + @SearchText + '%')
      AND (@IsActive IS NULL OR IsActive = @IsActive)
    ORDER BY LastName, FirstName
    OFFSET (@PageNumber - 1) * @PageSize ROWS
    FETCH NEXT @PageSize ROWS ONLY;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_User_Delete
    @UserGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.Users
    SET IsActive = 0,
        ModifiedAtUtc = SYSUTCDATETIME()
    WHERE UserGuid = @UserGuid;
END
GO
