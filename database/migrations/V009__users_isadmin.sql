-- Phase 2: administration rights. No groups/roles (out of scope per projet.md): a single flag
-- decides who may manage users and applications through the AuthSPE admin pages.
IF NOT EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('dbo.Users') AND name = 'IsAdmin')
BEGIN
    ALTER TABLE dbo.Users
        ADD IsAdmin BIT NOT NULL CONSTRAINT DF_Users_IsAdmin DEFAULT (0);
END
GO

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
        IsAdmin,
        CreatedAtUtc,
        ModifiedAtUtc
    FROM dbo.Users;
GO

-- Internal use only (login): the only proc that returns PasswordHash.
CREATE OR ALTER PROCEDURE dbo.sp_User_GetByEmailForAuth
    @Email NVARCHAR(256)
AS
BEGIN
    SET NOCOUNT ON;

    SELECT UserId, UserGuid, FirstName, LastName, Email, PasswordHash, PasswordAlgorithm, IsActive, IsAdmin
    FROM dbo.Users
    WHERE Email = @Email;
END
GO

-- Deliberately separate from sp_User_Update: the user API opened to client applications
-- (client_credentials) can modify a user but must never be able to grant admin rights.
CREATE OR ALTER PROCEDURE dbo.sp_User_SetAdmin
    @UserGuid UNIQUEIDENTIFIER,
    @IsAdmin  BIT
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.Users
    SET IsAdmin = @IsAdmin,
        ModifiedAtUtc = SYSUTCDATETIME()
    WHERE UserGuid = @UserGuid;
END
GO
