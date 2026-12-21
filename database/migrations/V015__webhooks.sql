-- User-modification webhook. When a user is created or changed, every active application with a
-- webhook URL is notified. The notification is minimal (event type and user GUID): the application
-- reads the user through the API if it needs the details, so no personal data travels in webhooks.
-- Notifications are queued here in the same transaction as the change (nothing is lost if the
-- application, or AuthSPE, is down), then sent and retried by the API's background dispatcher.
IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'WebhookDeliveries')
BEGIN
    CREATE TABLE dbo.WebhookDeliveries
    (
        WebhookDeliveryId BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_WebhookDeliveries PRIMARY KEY,
        -- "jti" of the signed notification: lets the application ignore a notification sent twice.
        EventGuid         UNIQUEIDENTIFIER NOT NULL CONSTRAINT DF_WebhookDeliveries_EventGuid DEFAULT NEWID(),
        ApplicationId     INT              NOT NULL,
        EventType         VARCHAR(40)      NOT NULL,
        UserGuid          UNIQUEIDENTIFIER NULL,
        CreatedAtUtc      DATETIME2        NOT NULL CONSTRAINT DF_WebhookDeliveries_CreatedAtUtc DEFAULT SYSUTCDATETIME(),
        AttemptCount      INT              NOT NULL CONSTRAINT DF_WebhookDeliveries_AttemptCount DEFAULT (0),
        -- NULL once delivered or abandoned. While a dispatcher holds the row, its lease end.
        NextAttemptAtUtc  DATETIME2        NULL,
        LastAttemptAtUtc  DATETIME2        NULL,
        LastStatusCode    INT              NULL,
        LastError         NVARCHAR(400)    NULL,
        DeliveredAtUtc    DATETIME2        NULL,
        AbandonedAtUtc    DATETIME2        NULL,
        CONSTRAINT UQ_WebhookDeliveries_EventGuid UNIQUE (EventGuid),
        CONSTRAINT CK_WebhookDeliveries_EventType CHECK (EventType IN ('user-created', 'user-updated', 'test')),
        CONSTRAINT FK_WebhookDeliveries_Applications FOREIGN KEY (ApplicationId)
            REFERENCES dbo.Applications (ApplicationId) ON DELETE CASCADE
    );

    CREATE INDEX IX_WebhookDeliveries_Due ON dbo.WebhookDeliveries (NextAttemptAtUtc)
        WHERE NextAttemptAtUtc IS NOT NULL;
    CREATE INDEX IX_WebhookDeliveries_Application ON dbo.WebhookDeliveries (ApplicationId, CreatedAtUtc);
END
GO

-- Queues one notification per active application that has a webhook URL. Called by the user
-- procedures, inside their transaction.
CREATE OR ALTER PROCEDURE dbo.sp_Webhook_EnqueueUserEvent
    @UserGuid  UNIQUEIDENTIFIER,
    @EventType VARCHAR(40)
AS
BEGIN
    SET NOCOUNT ON;

    INSERT INTO dbo.WebhookDeliveries (ApplicationId, EventType, UserGuid, NextAttemptAtUtc)
    SELECT a.ApplicationId, @EventType, @UserGuid, SYSUTCDATETIME()
    FROM dbo.Applications a
    WHERE a.IsActive = 1
      AND NULLIF(LTRIM(RTRIM(a.WebhookUrl)), N'') IS NOT NULL;
END
GO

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
    SET XACT_ABORT ON;

    BEGIN TRANSACTION;

    INSERT INTO dbo.Users (FirstName, LastName, LicenceNumber, Email, PasswordHash, PasswordAlgorithm)
    VALUES (@FirstName, @LastName, @LicenceNumber, @Email, @PasswordHash, @PasswordAlgorithm);

    SELECT @UserGuid = UserGuid FROM dbo.Users WHERE UserId = SCOPE_IDENTITY();

    EXEC dbo.sp_Webhook_EnqueueUserEvent @UserGuid = @UserGuid, @EventType = 'user-created';

    COMMIT TRANSACTION;
END
GO

-- Notifies only when something the applications can see actually changed (binary comparison, so
-- that a change of case in a name or an email counts).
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
    SET XACT_ABORT ON;

    BEGIN TRANSACTION;

    DECLARE @Changed BIT = CASE WHEN EXISTS (
        SELECT 1
        FROM dbo.Users WITH (UPDLOCK)
        WHERE UserGuid = @UserGuid
          AND (   FirstName COLLATE Latin1_General_BIN2 <> @FirstName
               OR LastName COLLATE Latin1_General_BIN2 <> @LastName
               OR ISNULL(LicenceNumber, N'') COLLATE Latin1_General_BIN2 <> ISNULL(@LicenceNumber, N'')
               OR Email COLLATE Latin1_General_BIN2 <> @Email
               OR IsActive <> @IsActive)) THEN 1 ELSE 0 END;

    UPDATE dbo.Users
    SET FirstName = @FirstName,
        LastName = @LastName,
        LicenceNumber = @LicenceNumber,
        Email = @Email,
        IsActive = @IsActive,
        ModifiedAtUtc = SYSUTCDATETIME()
    WHERE UserGuid = @UserGuid;

    IF @Changed = 1
        EXEC dbo.sp_Webhook_EnqueueUserEvent @UserGuid = @UserGuid, @EventType = 'user-updated';

    COMMIT TRANSACTION;
END
GO

-- "Delete" deactivates the account: a change the applications must hear about.
CREATE OR ALTER PROCEDURE dbo.sp_User_Delete
    @UserGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    BEGIN TRANSACTION;

    UPDATE dbo.Users
    SET IsActive = 0,
        ModifiedAtUtc = SYSUTCDATETIME()
    WHERE UserGuid = @UserGuid
      AND IsActive = 1;

    IF @@ROWCOUNT > 0
        EXEC dbo.sp_Webhook_EnqueueUserEvent @UserGuid = @UserGuid, @EventType = 'user-updated';

    COMMIT TRANSACTION;
END
GO

-- Test notification from the Applications page. Returns 1 when queued, 0 when the application is
-- unknown, inactive or has no webhook URL.
CREATE OR ALTER PROCEDURE dbo.sp_WebhookDelivery_EnqueueTest
    @ApplicationGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    INSERT INTO dbo.WebhookDeliveries (ApplicationId, EventType, UserGuid, NextAttemptAtUtc)
    SELECT a.ApplicationId, 'test', NULL, SYSUTCDATETIME()
    FROM dbo.Applications a
    WHERE a.ApplicationGuid = @ApplicationGuid
      AND a.IsActive = 1
      AND NULLIF(LTRIM(RTRIM(a.WebhookUrl)), N'') IS NOT NULL;

    SELECT @@ROWCOUNT AS Queued;
END
GO

-- Takes up to @BatchSize due notifications for this dispatcher: their next attempt is pushed back
-- by @LeaseSeconds, so that another instance does not send them at the same time (READPAST skips
-- rows already taken). Finished notifications older than 30 days are purged on the way.
CREATE OR ALTER PROCEDURE dbo.sp_WebhookDelivery_ClaimDue
    @BatchSize    INT,
    @LeaseSeconds INT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Now DATETIME2 = SYSUTCDATETIME();
    DECLARE @Claimed TABLE (WebhookDeliveryId BIGINT PRIMARY KEY);

    DELETE FROM dbo.WebhookDeliveries
    WHERE NextAttemptAtUtc IS NULL
      AND COALESCE(DeliveredAtUtc, AbandonedAtUtc) < DATEADD(DAY, -30, @Now);

    WITH due AS
    (
        SELECT TOP (@BatchSize) WebhookDeliveryId, NextAttemptAtUtc
        FROM dbo.WebhookDeliveries WITH (UPDLOCK, READPAST, ROWLOCK)
        WHERE NextAttemptAtUtc <= @Now
        ORDER BY NextAttemptAtUtc
    )
    UPDATE due
    SET NextAttemptAtUtc = DATEADD(SECOND, @LeaseSeconds, @Now)
    OUTPUT inserted.WebhookDeliveryId INTO @Claimed;

    SELECT d.WebhookDeliveryId, d.EventGuid, d.EventType, d.UserGuid, d.AttemptCount,
           a.ClientId, a.WebhookUrl, a.IsActive AS ApplicationIsActive
    FROM @Claimed c
    INNER JOIN dbo.WebhookDeliveries d ON d.WebhookDeliveryId = c.WebhookDeliveryId
    INNER JOIN dbo.Applications a ON a.ApplicationId = d.ApplicationId;
END
GO

-- Records one attempt. Success: delivered. Failure: next attempt in @RetryAfterSeconds, or
-- abandoned when it is NULL (no attempt left, or the application no longer takes webhooks).
CREATE OR ALTER PROCEDURE dbo.sp_WebhookDelivery_RecordAttempt
    @WebhookDeliveryId BIGINT,
    @Succeeded         BIT,
    @StatusCode        INT = NULL,
    @Error             NVARCHAR(400) = NULL,
    @RetryAfterSeconds INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Now DATETIME2 = SYSUTCDATETIME();

    UPDATE dbo.WebhookDeliveries
    SET AttemptCount = AttemptCount + 1,
        LastAttemptAtUtc = @Now,
        LastStatusCode = @StatusCode,
        LastError = CASE WHEN @Succeeded = 1 THEN NULL ELSE @Error END,
        DeliveredAtUtc = CASE WHEN @Succeeded = 1 THEN @Now ELSE NULL END,
        AbandonedAtUtc = CASE WHEN @Succeeded = 0 AND @RetryAfterSeconds IS NULL THEN @Now ELSE NULL END,
        NextAttemptAtUtc = CASE WHEN @Succeeded = 0 AND @RetryAfterSeconds IS NOT NULL
                                THEN DATEADD(SECOND, @RetryAfterSeconds, @Now) ELSE NULL END
    WHERE WebhookDeliveryId = @WebhookDeliveryId;
END
GO

-- Recent notifications of one application, for the administrators.
CREATE OR ALTER PROCEDURE dbo.sp_WebhookDelivery_ListByApplication
    @ApplicationGuid UNIQUEIDENTIFIER,
    @Top             INT
AS
BEGIN
    SET NOCOUNT ON;

    SELECT TOP (@Top) d.EventGuid, d.EventType, d.UserGuid, d.CreatedAtUtc, d.AttemptCount,
           d.NextAttemptAtUtc, d.LastAttemptAtUtc, d.LastStatusCode, d.LastError,
           d.DeliveredAtUtc, d.AbandonedAtUtc
    FROM dbo.WebhookDeliveries d
    INNER JOIN dbo.Applications a ON a.ApplicationId = d.ApplicationId
    WHERE a.ApplicationGuid = @ApplicationGuid
    ORDER BY d.WebhookDeliveryId DESC;
END
GO
