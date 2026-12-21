-- Phase 2: OAuth 2.0 authorization codes (Authorization Code + PKCE grant).
-- Only the SHA-256 hash of a code is stored; codes are single-use and short-lived.
IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'AuthorizationCodes')
BEGIN
    CREATE TABLE dbo.AuthorizationCodes
    (
        AuthorizationCodeId BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_AuthorizationCodes PRIMARY KEY,
        CodeHash            CHAR(64)           NOT NULL,
        ApplicationId       INT                NOT NULL,
        UserId              INT                NOT NULL,
        RedirectUri         NVARCHAR(500)      NOT NULL,
        CodeChallenge       VARCHAR(128)       NOT NULL,
        CreatedAtUtc        DATETIME2          NOT NULL CONSTRAINT DF_AuthorizationCodes_CreatedAtUtc DEFAULT SYSUTCDATETIME(),
        ExpiresAtUtc        DATETIME2          NOT NULL,
        ConsumedAtUtc       DATETIME2          NULL,
        CONSTRAINT UQ_AuthorizationCodes_CodeHash UNIQUE (CodeHash),
        CONSTRAINT FK_AuthorizationCodes_Applications FOREIGN KEY (ApplicationId)
            REFERENCES dbo.Applications (ApplicationId) ON DELETE CASCADE,
        CONSTRAINT FK_AuthorizationCodes_Users FOREIGN KEY (UserId)
            REFERENCES dbo.Users (UserId) ON DELETE CASCADE
    );

    CREATE INDEX IX_AuthorizationCodes_ExpiresAtUtc ON dbo.AuthorizationCodes (ExpiresAtUtc);
END
GO

-- The expiry is computed by SQL Server (not passed in) so that creation and consumption use
-- the same clock. Codes expired for more than an hour are purged on the way.
CREATE OR ALTER PROCEDURE dbo.sp_AuthorizationCode_Create
    @CodeHash        CHAR(64),
    @ClientId        NVARCHAR(100),
    @UserGuid        UNIQUEIDENTIFIER,
    @RedirectUri     NVARCHAR(500),
    @CodeChallenge   VARCHAR(128),
    @LifetimeSeconds INT
AS
BEGIN
    SET NOCOUNT ON;

    DELETE FROM dbo.AuthorizationCodes
    WHERE ExpiresAtUtc < DATEADD(HOUR, -1, SYSUTCDATETIME());

    INSERT INTO dbo.AuthorizationCodes (CodeHash, ApplicationId, UserId, RedirectUri, CodeChallenge, ExpiresAtUtc)
    SELECT @CodeHash, a.ApplicationId, u.UserId, @RedirectUri, @CodeChallenge,
           DATEADD(SECOND, @LifetimeSeconds, SYSUTCDATETIME())
    FROM dbo.Applications a
    CROSS JOIN dbo.Users u
    WHERE a.ClientId = @ClientId
      AND u.UserGuid = @UserGuid;

    IF @@ROWCOUNT <> 1
        THROW 50001, 'Unknown client or user for authorization code.', 1;
END
GO

-- Atomically marks the code as consumed and returns it, only if it was neither consumed nor
-- expired: a code can therefore be exchanged exactly once, even under concurrent requests.
-- Returns no row when the code is unknown, already used or expired.
CREATE OR ALTER PROCEDURE dbo.sp_AuthorizationCode_Consume
    @CodeHash CHAR(64)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Consumed TABLE
    (
        ApplicationId INT,
        UserId        INT,
        RedirectUri   NVARCHAR(500),
        CodeChallenge VARCHAR(128)
    );

    UPDATE dbo.AuthorizationCodes
    SET ConsumedAtUtc = SYSUTCDATETIME()
    OUTPUT inserted.ApplicationId, inserted.UserId, inserted.RedirectUri, inserted.CodeChallenge
        INTO @Consumed
    WHERE CodeHash = @CodeHash
      AND ConsumedAtUtc IS NULL
      AND ExpiresAtUtc > SYSUTCDATETIME();

    SELECT a.ClientId, u.UserGuid, c.RedirectUri, c.CodeChallenge
    FROM @Consumed c
    INNER JOIN dbo.Applications a ON a.ApplicationId = c.ApplicationId
    INNER JOIN dbo.Users u ON u.UserId = c.UserId;
END
GO
