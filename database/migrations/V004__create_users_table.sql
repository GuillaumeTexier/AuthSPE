IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'Users')
BEGIN
    CREATE TABLE dbo.Users
    (
        UserId            INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Users PRIMARY KEY,
        UserGuid          UNIQUEIDENTIFIER   NOT NULL CONSTRAINT DF_Users_UserGuid DEFAULT NEWID(),
        LastName          NVARCHAR(100)      NOT NULL,
        FirstName         NVARCHAR(100)      NOT NULL,
        LicenceNumber     NVARCHAR(50)       NULL,
        Email             NVARCHAR(256) COLLATE Latin1_General_CI_AS NOT NULL,
        PasswordHash      NVARCHAR(500)      NOT NULL,
        PasswordAlgorithm NVARCHAR(50)       NOT NULL CONSTRAINT DF_Users_PasswordAlgorithm DEFAULT ('AspNetCoreIdentityV3'),
        IsActive          BIT                NOT NULL CONSTRAINT DF_Users_IsActive DEFAULT (1),
        CreatedAtUtc      DATETIME2          NOT NULL CONSTRAINT DF_Users_CreatedAtUtc DEFAULT SYSUTCDATETIME(),
        ModifiedAtUtc     DATETIME2          NULL,
        CONSTRAINT UQ_Users_UserGuid UNIQUE (UserGuid),
        CONSTRAINT UQ_Users_Email UNIQUE (Email)
    );

    -- Filtered unique index: several users may have no licence number (NULL), but no two
    -- users may share the same non-null one.
    CREATE UNIQUE INDEX UQ_Users_LicenceNumber ON dbo.Users (LicenceNumber) WHERE LicenceNumber IS NOT NULL;
END
GO
