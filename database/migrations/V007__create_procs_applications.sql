IF NOT EXISTS (SELECT 1 FROM sys.types WHERE name = 'udt_RedirectUriList' AND is_table_type = 1)
BEGIN
    CREATE TYPE dbo.udt_RedirectUriList AS TABLE
    (
        RedirectUri NVARCHAR(500) NOT NULL
    );
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_Application_Create
    @Name             NVARCHAR(200),
    @Url              NVARCHAR(500),
    @ClientId         NVARCHAR(100),
    @ClientSecretHash NVARCHAR(500),
    @WebhookUrl       NVARCHAR(500) = NULL,
    @RedirectUris     dbo.udt_RedirectUriList READONLY,
    @ApplicationGuid  UNIQUEIDENTIFIER OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    BEGIN TRANSACTION;

    INSERT INTO dbo.Applications (Name, Url, ClientId, ClientSecretHash, WebhookUrl)
    VALUES (@Name, @Url, @ClientId, @ClientSecretHash, @WebhookUrl);

    DECLARE @NewApplicationId INT = SCOPE_IDENTITY();
    SELECT @ApplicationGuid = ApplicationGuid FROM dbo.Applications WHERE ApplicationId = @NewApplicationId;

    INSERT INTO dbo.ApplicationRedirectUris (ApplicationId, RedirectUri)
    SELECT @NewApplicationId, RedirectUri FROM @RedirectUris;

    COMMIT TRANSACTION;
END
GO

-- Two result sets: the application row (vw_Applications, no secret), then its redirect URIs.
CREATE OR ALTER PROCEDURE dbo.sp_Application_GetByGuid
    @ApplicationGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    SELECT * FROM dbo.vw_Applications WHERE ApplicationGuid = @ApplicationGuid;

    SELECT RedirectUri
    FROM dbo.vw_ApplicationRedirectUris
    WHERE ApplicationGuid = @ApplicationGuid;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_Application_Update
    @ApplicationGuid UNIQUEIDENTIFIER,
    @Name            NVARCHAR(200),
    @Url             NVARCHAR(500),
    @WebhookUrl      NVARCHAR(500) = NULL,
    @IsActive        BIT
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.Applications
    SET Name = @Name,
        Url = @Url,
        WebhookUrl = @WebhookUrl,
        IsActive = @IsActive,
        ModifiedAtUtc = SYSUTCDATETIME()
    WHERE ApplicationGuid = @ApplicationGuid;
END
GO

-- Deliberately separate from sp_Application_Update: regenerating a secret is a distinct, sensitive action.
CREATE OR ALTER PROCEDURE dbo.sp_Application_RegenerateSecret
    @ApplicationGuid     UNIQUEIDENTIFIER,
    @NewClientSecretHash NVARCHAR(500)
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.Applications
    SET ClientSecretHash = @NewClientSecretHash,
        ModifiedAtUtc = SYSUTCDATETIME()
    WHERE ApplicationGuid = @ApplicationGuid;
END
GO

-- Internal use only (OAuth2 token exchange in Phase 2): the only proc that returns ClientSecretHash.
CREATE OR ALTER PROCEDURE dbo.sp_Application_GetSecretHashByClientId
    @ClientId NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    SELECT ApplicationGuid, ClientId, ClientSecretHash, IsActive
    FROM dbo.Applications
    WHERE ClientId = @ClientId;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_Application_Search
    @NameFilter NVARCHAR(200) = NULL,
    @IsActive   BIT = NULL,
    @PageNumber INT = 1,
    @PageSize   INT = 50
AS
BEGIN
    SET NOCOUNT ON;

    SELECT *
    FROM dbo.vw_Applications
    WHERE (@NameFilter IS NULL OR Name LIKE '%' + @NameFilter + '%')
      AND (@IsActive IS NULL OR IsActive = @IsActive)
    ORDER BY Name
    OFFSET (@PageNumber - 1) * @PageSize ROWS
    FETCH NEXT @PageSize ROWS ONLY;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_Application_Delete
    @ApplicationGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.Applications
    SET IsActive = 0,
        ModifiedAtUtc = SYSUTCDATETIME()
    WHERE ApplicationGuid = @ApplicationGuid;
END
GO
