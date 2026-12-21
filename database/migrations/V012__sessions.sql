-- Phase 3: server-side SSO sessions. The browser holds an opaque random token in the
-- __Host-authspe_session cookie; only its SHA-256 hash is stored here, so a database leak
-- does not leak usable sessions. Revocation (logout) takes effect immediately.
IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'Sessions')
BEGIN
    CREATE TABLE dbo.Sessions
    (
        SessionId            BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Sessions PRIMARY KEY,
        TokenHash            CHAR(64)           NOT NULL,
        UserId               INT                NOT NULL,
        IsPersistent         BIT                NOT NULL,
        CreatedAtUtc         DATETIME2          NOT NULL CONSTRAINT DF_Sessions_CreatedAtUtc DEFAULT SYSUTCDATETIME(),
        LastSeenAtUtc        DATETIME2          NOT NULL CONSTRAINT DF_Sessions_LastSeenAtUtc DEFAULT SYSUTCDATETIME(),
        -- Sliding expiry (idle timeout), never later than AbsoluteExpiresAtUtc.
        ExpiresAtUtc         DATETIME2          NOT NULL,
        AbsoluteExpiresAtUtc DATETIME2          NOT NULL,
        RevokedAtUtc         DATETIME2          NULL,
        UserAgent            NVARCHAR(300)      NULL,
        IpAddress            VARCHAR(45)        NULL,
        CONSTRAINT UQ_Sessions_TokenHash UNIQUE (TokenHash),
        CONSTRAINT FK_Sessions_Users FOREIGN KEY (UserId)
            REFERENCES dbo.Users (UserId) ON DELETE CASCADE
    );

    CREATE INDEX IX_Sessions_ExpiresAtUtc ON dbo.Sessions (ExpiresAtUtc);
    CREATE INDEX IX_Sessions_UserId ON dbo.Sessions (UserId);
END
GO

-- Expiries are computed by SQL Server (not passed in) so that creation, validation and
-- revocation all use the same clock. Sessions expired or revoked for more than a day are
-- purged on the way.
CREATE OR ALTER PROCEDURE dbo.sp_Session_Create
    @TokenHash          CHAR(64),
    @UserGuid           UNIQUEIDENTIFIER,
    @IsPersistent       BIT,
    @IdleMinutes        INT,
    @MaxLifetimeMinutes INT,
    @UserAgent          NVARCHAR(300) = NULL,
    @IpAddress          VARCHAR(45) = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Now DATETIME2 = SYSUTCDATETIME();
    DECLARE @AbsoluteExpiresAtUtc DATETIME2 = DATEADD(MINUTE, @MaxLifetimeMinutes, @Now);
    DECLARE @IdleExpiresAtUtc DATETIME2 = DATEADD(MINUTE, @IdleMinutes, @Now);

    DELETE FROM dbo.Sessions
    WHERE ExpiresAtUtc < DATEADD(DAY, -1, @Now)
       OR RevokedAtUtc < DATEADD(DAY, -1, @Now);

    INSERT INTO dbo.Sessions (TokenHash, UserId, IsPersistent, CreatedAtUtc, LastSeenAtUtc,
                              ExpiresAtUtc, AbsoluteExpiresAtUtc, UserAgent, IpAddress)
    SELECT @TokenHash, u.UserId, @IsPersistent, @Now, @Now,
           CASE WHEN @IdleExpiresAtUtc < @AbsoluteExpiresAtUtc THEN @IdleExpiresAtUtc ELSE @AbsoluteExpiresAtUtc END,
           @AbsoluteExpiresAtUtc, @UserAgent, @IpAddress
    FROM dbo.Users u
    WHERE u.UserGuid = @UserGuid;

    IF @@ROWCOUNT <> 1
        THROW 50002, 'Unknown user for session.', 1;
END
GO

-- Returns the session's user (UserGuid, IsAdmin) when the session is neither revoked nor
-- expired and the user is still active; no row otherwise. Slides the idle expiry, capped by
-- the absolute one, at most once a minute to limit writes.
CREATE OR ALTER PROCEDURE dbo.sp_Session_Validate
    @TokenHash   CHAR(64),
    @IdleMinutes INT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Now DATETIME2 = SYSUTCDATETIME();
    DECLARE @IdleExpiresAtUtc DATETIME2 = DATEADD(MINUTE, @IdleMinutes, @Now);

    UPDATE dbo.Sessions
    SET LastSeenAtUtc = @Now,
        ExpiresAtUtc = CASE WHEN @IdleExpiresAtUtc < AbsoluteExpiresAtUtc THEN @IdleExpiresAtUtc ELSE AbsoluteExpiresAtUtc END
    WHERE TokenHash = @TokenHash
      AND RevokedAtUtc IS NULL
      AND ExpiresAtUtc > @Now
      AND LastSeenAtUtc < DATEADD(MINUTE, -1, @Now);

    SELECT u.UserGuid, u.IsAdmin
    FROM dbo.Sessions s
    INNER JOIN dbo.Users u ON u.UserId = s.UserId
    WHERE s.TokenHash = @TokenHash
      AND s.RevokedAtUtc IS NULL
      AND s.ExpiresAtUtc > @Now
      AND u.IsActive = 1;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_Session_Revoke
    @TokenHash CHAR(64)
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.Sessions
    SET RevokedAtUtc = SYSUTCDATETIME()
    WHERE TokenHash = @TokenHash
      AND RevokedAtUtc IS NULL;
END
GO
