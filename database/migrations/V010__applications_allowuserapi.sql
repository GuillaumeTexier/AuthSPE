-- Phase 2: an application may call the user REST API (client_credentials grant) only if an
-- administrator explicitly allowed it. Off by default.
IF NOT EXISTS (SELECT 1 FROM sys.columns WHERE object_id = OBJECT_ID('dbo.Applications') AND name = 'AllowUserApi')
BEGIN
    ALTER TABLE dbo.Applications
        ADD AllowUserApi BIT NOT NULL CONSTRAINT DF_Applications_AllowUserApi DEFAULT (0);
END
GO

-- Never selects ClientSecretHash: only sp_Application_GetSecretHashByClientId (internal use) may read it.
CREATE OR ALTER VIEW dbo.vw_Applications
AS
    SELECT
        ApplicationId,
        ApplicationGuid,
        Name,
        Url,
        ClientId,
        WebhookUrl,
        IsActive,
        AllowUserApi,
        CreatedAtUtc,
        ModifiedAtUtc
    FROM dbo.Applications;
GO

CREATE OR ALTER PROCEDURE dbo.sp_Application_Create
    @Name             NVARCHAR(200),
    @Url              NVARCHAR(500),
    @ClientId         NVARCHAR(100),
    @ClientSecretHash NVARCHAR(500),
    @WebhookUrl       NVARCHAR(500) = NULL,
    @AllowUserApi     BIT = 0,
    @RedirectUris     dbo.udt_RedirectUriList READONLY,
    @ApplicationGuid  UNIQUEIDENTIFIER OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    BEGIN TRANSACTION;

    INSERT INTO dbo.Applications (Name, Url, ClientId, ClientSecretHash, WebhookUrl, AllowUserApi)
    VALUES (@Name, @Url, @ClientId, @ClientSecretHash, @WebhookUrl, @AllowUserApi);

    DECLARE @NewApplicationId INT = SCOPE_IDENTITY();
    SELECT @ApplicationGuid = ApplicationGuid FROM dbo.Applications WHERE ApplicationId = @NewApplicationId;

    INSERT INTO dbo.ApplicationRedirectUris (ApplicationId, RedirectUri)
    SELECT @NewApplicationId, RedirectUri FROM @RedirectUris;

    COMMIT TRANSACTION;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_Application_Update
    @ApplicationGuid UNIQUEIDENTIFIER,
    @Name            NVARCHAR(200),
    @Url             NVARCHAR(500),
    @WebhookUrl      NVARCHAR(500) = NULL,
    @IsActive        BIT,
    @AllowUserApi    BIT = 0
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.Applications
    SET Name = @Name,
        Url = @Url,
        WebhookUrl = @WebhookUrl,
        IsActive = @IsActive,
        AllowUserApi = @AllowUserApi,
        ModifiedAtUtc = SYSUTCDATETIME()
    WHERE ApplicationGuid = @ApplicationGuid;
END
GO

-- Internal use only (OAuth2 token endpoint): the only proc that returns ClientSecretHash.
CREATE OR ALTER PROCEDURE dbo.sp_Application_GetSecretHashByClientId
    @ClientId NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    SELECT ApplicationGuid, ClientId, ClientSecretHash, IsActive, AllowUserApi
    FROM dbo.Applications
    WHERE ClientId = @ClientId;
END
GO

-- Used by /oauth/authorize. Same two result sets as sp_Application_GetByGuid: the application
-- row (vw_Applications, no secret), then its redirect URIs.
CREATE OR ALTER PROCEDURE dbo.sp_Application_GetByClientId
    @ClientId NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;

    SELECT * FROM dbo.vw_Applications WHERE ClientId = @ClientId;

    SELECT r.RedirectUri
    FROM dbo.vw_ApplicationRedirectUris r
    INNER JOIN dbo.vw_Applications a ON a.ApplicationId = r.ApplicationId
    WHERE a.ClientId = @ClientId;
END
GO
