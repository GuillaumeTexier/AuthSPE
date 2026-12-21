-- Phase 5: per-account protection against password (and second factor) guessing spread over many
-- IP addresses. Failures are counted per login identifier, whether or not an account exists, so
-- that being locked reveals nothing about which emails are registered. The key is the SHA-256 of
-- the normalized email (computed by the API): the email itself is not stored here.
-- Locks are always temporary: a permanent lock would let anyone lock a member out at will.
IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'LoginThrottle')
BEGIN
    CREATE TABLE dbo.LoginThrottle
    (
        ThrottleKey      CHAR(64)  NOT NULL CONSTRAINT PK_LoginThrottle PRIMARY KEY,
        FailedCount      INT       NOT NULL,
        LastFailureAtUtc DATETIME2 NOT NULL,
        LockedUntilUtc   DATETIME2 NULL
    );

    CREATE INDEX IX_LoginThrottle_LastFailureAtUtc ON dbo.LoginThrottle (LastFailureAtUtc);
END
GO

-- Seconds left before the identifier may try again (0 when it is not locked). Rounded up, so that
-- a client honouring Retry-After never comes back a little too early.
CREATE OR ALTER PROCEDURE dbo.sp_LoginThrottle_GetLock
    @ThrottleKey CHAR(64)
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Now DATETIME2 = SYSUTCDATETIME();

    SELECT ISNULL(MAX(CAST(CEILING(DATEDIFF_BIG(MILLISECOND, @Now, LockedUntilUtc) / 1000.0) AS INT)), 0) AS LockSeconds
    FROM dbo.LoginThrottle
    WHERE ThrottleKey = @ThrottleKey
      AND LockedUntilUtc > @Now;
END
GO

-- Counts one failure and returns the new count. The count starts again from 1 when the previous
-- failure is older than @ResetAfterMinutes. Rows idle for that long are purged on the way.
CREATE OR ALTER PROCEDURE dbo.sp_LoginThrottle_RegisterFailure
    @ThrottleKey       CHAR(64),
    @ResetAfterMinutes INT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Now DATETIME2 = SYSUTCDATETIME();
    DECLARE @ResetBefore DATETIME2 = DATEADD(MINUTE, -@ResetAfterMinutes, @Now);
    DECLARE @Result TABLE (FailedCount INT);

    DELETE FROM dbo.LoginThrottle
    WHERE LastFailureAtUtc < @ResetBefore
      AND (LockedUntilUtc IS NULL OR LockedUntilUtc < @Now)
      AND ThrottleKey <> @ThrottleKey;

    -- UPDLOCK + HOLDLOCK: two concurrent failures on the same key cannot both insert or both read
    -- the same count.
    MERGE dbo.LoginThrottle WITH (UPDLOCK, HOLDLOCK) AS t
    USING (SELECT @ThrottleKey AS ThrottleKey) AS s
        ON t.ThrottleKey = s.ThrottleKey
    WHEN MATCHED THEN
        UPDATE SET FailedCount = CASE WHEN t.LastFailureAtUtc < @ResetBefore THEN 1 ELSE t.FailedCount + 1 END,
                   LastFailureAtUtc = @Now
    WHEN NOT MATCHED THEN
        INSERT (ThrottleKey, FailedCount, LastFailureAtUtc) VALUES (@ThrottleKey, 1, @Now)
    OUTPUT inserted.FailedCount INTO @Result;

    SELECT FailedCount FROM @Result;
END
GO

-- Locks the identifier for @LockSeconds from now. Never shortens a lock already in place.
CREATE OR ALTER PROCEDURE dbo.sp_LoginThrottle_Lock
    @ThrottleKey CHAR(64),
    @LockSeconds INT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Until DATETIME2 = DATEADD(SECOND, @LockSeconds, SYSUTCDATETIME());

    UPDATE dbo.LoginThrottle
    SET LockedUntilUtc = @Until
    WHERE ThrottleKey = @ThrottleKey
      AND (LockedUntilUtc IS NULL OR LockedUntilUtc < @Until);
END
GO

-- Successful sign-in: the identifier starts again with a clean slate.
CREATE OR ALTER PROCEDURE dbo.sp_LoginThrottle_Reset
    @ThrottleKey CHAR(64)
AS
BEGIN
    SET NOCOUNT ON;

    DELETE FROM dbo.LoginThrottle WHERE ThrottleKey = @ThrottleKey;
END
GO

-- A pending MFA login now also returns the user's email: second-factor failures count against the
-- same per-account lock as password failures.
CREATE OR ALTER PROCEDURE dbo.sp_MfaChallenge_GetLogin
    @TokenHash   CHAR(64),
    @MaxAttempts INT
AS
BEGIN
    SET NOCOUNT ON;

    SELECT u.UserGuid, u.Email, c.IsPersistent, c.OptionsJson
    FROM dbo.MfaChallenges c
    INNER JOIN dbo.Users u ON u.UserId = c.UserId
    WHERE c.TokenHash = @TokenHash
      AND c.Purpose = 'login'
      AND c.ExpiresAtUtc > SYSUTCDATETIME()
      AND c.FailedAttempts < @MaxAttempts
      AND u.IsActive = 1;
END
GO
