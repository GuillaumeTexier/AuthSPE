-- Phase 4: optional multi-factor authentication, as a second factor after the password.
-- TOTP (RFC 6238, secret encrypted by the backend with AES-GCM), WebAuthn credentials (public
-- keys only), single-use recovery codes (SHA-256 of 80-bit codes) and short-lived challenges
-- (pending logins between password and second factor, pending WebAuthn registrations).

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'UserTotp')
BEGIN
    CREATE TABLE dbo.UserTotp
    (
        UserId          INT             NOT NULL CONSTRAINT PK_UserTotp PRIMARY KEY,
        SecretEncrypted VARBINARY(200)  NOT NULL,
        -- NULL while the user has not yet proven, with a first code, that the app is set up.
        ConfirmedAtUtc  DATETIME2       NULL,
        -- Highest time step already accepted: a code is never accepted twice (replay).
        LastUsedStep    BIGINT          NOT NULL CONSTRAINT DF_UserTotp_LastUsedStep DEFAULT (0),
        CreatedAtUtc    DATETIME2       NOT NULL CONSTRAINT DF_UserTotp_CreatedAtUtc DEFAULT SYSUTCDATETIME(),
        CONSTRAINT FK_UserTotp_Users FOREIGN KEY (UserId) REFERENCES dbo.Users (UserId) ON DELETE CASCADE
    );
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'UserWebAuthnCredentials')
BEGIN
    CREATE TABLE dbo.UserWebAuthnCredentials
    (
        WebAuthnCredentialId INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_UserWebAuthnCredentials PRIMARY KEY,
        CredentialGuid       UNIQUEIDENTIFIER  NOT NULL CONSTRAINT DF_UserWebAuthnCredentials_CredentialGuid DEFAULT NEWID(),
        UserId               INT               NOT NULL,
        CredentialId         VARBINARY(1023)   NOT NULL,
        PublicKey            VARBINARY(MAX)    NOT NULL,
        SignCount            BIGINT            NOT NULL,
        AaGuid               UNIQUEIDENTIFIER  NULL,
        Name                 NVARCHAR(100)     NOT NULL,
        CreatedAtUtc         DATETIME2         NOT NULL CONSTRAINT DF_UserWebAuthnCredentials_CreatedAtUtc DEFAULT SYSUTCDATETIME(),
        LastUsedAtUtc        DATETIME2         NULL,
        CONSTRAINT UQ_UserWebAuthnCredentials_CredentialGuid UNIQUE (CredentialGuid),
        CONSTRAINT UQ_UserWebAuthnCredentials_CredentialId UNIQUE (CredentialId),
        CONSTRAINT FK_UserWebAuthnCredentials_Users FOREIGN KEY (UserId) REFERENCES dbo.Users (UserId) ON DELETE CASCADE
    );

    CREATE INDEX IX_UserWebAuthnCredentials_UserId ON dbo.UserWebAuthnCredentials (UserId);
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'UserRecoveryCodes')
BEGIN
    CREATE TABLE dbo.UserRecoveryCodes
    (
        UserRecoveryCodeId INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_UserRecoveryCodes PRIMARY KEY,
        UserId             INT               NOT NULL,
        CodeHash           CHAR(64)          NOT NULL,
        UsedAtUtc          DATETIME2         NULL,
        CONSTRAINT FK_UserRecoveryCodes_Users FOREIGN KEY (UserId) REFERENCES dbo.Users (UserId) ON DELETE CASCADE
    );

    CREATE INDEX IX_UserRecoveryCodes_UserId ON dbo.UserRecoveryCodes (UserId);
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'MfaChallenges')
BEGIN
    CREATE TABLE dbo.MfaChallenges
    (
        MfaChallengeId BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_MfaChallenges PRIMARY KEY,
        -- 'login': password checked, second factor pending (TokenHash = hash of the MFA cookie).
        -- 'webauthn-register': WebAuthn creation options awaiting the browser's answer (one per user).
        Purpose        VARCHAR(20)        NOT NULL,
        TokenHash      CHAR(64)           NULL,
        UserId         INT                NOT NULL,
        IsPersistent   BIT                NOT NULL CONSTRAINT DF_MfaChallenges_IsPersistent DEFAULT (0),
        OptionsJson    NVARCHAR(MAX)      NULL,
        FailedAttempts INT                NOT NULL CONSTRAINT DF_MfaChallenges_FailedAttempts DEFAULT (0),
        CreatedAtUtc   DATETIME2          NOT NULL CONSTRAINT DF_MfaChallenges_CreatedAtUtc DEFAULT SYSUTCDATETIME(),
        ExpiresAtUtc   DATETIME2          NOT NULL,
        CONSTRAINT CK_MfaChallenges_Purpose CHECK (Purpose IN ('login', 'webauthn-register')),
        CONSTRAINT FK_MfaChallenges_Users FOREIGN KEY (UserId) REFERENCES dbo.Users (UserId) ON DELETE CASCADE
    );

    CREATE UNIQUE INDEX UQ_MfaChallenges_TokenHash ON dbo.MfaChallenges (TokenHash) WHERE TokenHash IS NOT NULL;
    CREATE INDEX IX_MfaChallenges_UserId ON dbo.MfaChallenges (UserId);
    CREATE INDEX IX_MfaChallenges_ExpiresAtUtc ON dbo.MfaChallenges (ExpiresAtUtc);
END
GO

IF NOT EXISTS (SELECT 1 FROM sys.types WHERE name = 'udt_HashList' AND is_table_type = 1)
BEGIN
    CREATE TYPE dbo.udt_HashList AS TABLE
    (
        Hash CHAR(64) NOT NULL
    );
END
GO

-- MfaEnabled: a confirmed TOTP or at least one WebAuthn credential.
-- Never selects PasswordHash: only sp_User_GetByEmailForAuth (internal use) may read it.
CREATE OR ALTER VIEW dbo.vw_Users
AS
    SELECT
        u.UserId,
        u.UserGuid,
        u.LastName,
        u.FirstName,
        u.LicenceNumber,
        u.Email,
        u.IsActive,
        u.IsAdmin,
        u.CreatedAtUtc,
        u.ModifiedAtUtc,
        CAST(CASE
            WHEN EXISTS (SELECT 1 FROM dbo.UserTotp t WHERE t.UserId = u.UserId AND t.ConfirmedAtUtc IS NOT NULL)
              OR EXISTS (SELECT 1 FROM dbo.UserWebAuthnCredentials c WHERE c.UserId = u.UserId)
            THEN 1 ELSE 0 END AS BIT) AS MfaEnabled
    FROM dbo.Users u;
GO

-- ---------------------------------------------------------------------------------------------
-- Status
-- ---------------------------------------------------------------------------------------------

-- One row (no row for an unknown user): which second factors the user can use.
CREATE OR ALTER PROCEDURE dbo.sp_UserMfa_GetStatus
    @UserGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    SELECT
        CAST(CASE WHEN EXISTS (SELECT 1 FROM dbo.UserTotp t WHERE t.UserId = u.UserId AND t.ConfirmedAtUtc IS NOT NULL)
             THEN 1 ELSE 0 END AS BIT) AS TotpEnabled,
        (SELECT COUNT(*) FROM dbo.UserWebAuthnCredentials c WHERE c.UserId = u.UserId) AS WebAuthnCredentialCount,
        (SELECT COUNT(*) FROM dbo.UserRecoveryCodes r WHERE r.UserId = u.UserId AND r.UsedAtUtc IS NULL) AS RecoveryCodesRemaining
    FROM dbo.Users u
    WHERE u.UserGuid = @UserGuid;
END
GO

-- Administrator reset (lost device): removes every second factor and pending challenge.
CREATE OR ALTER PROCEDURE dbo.sp_UserMfa_Reset
    @UserGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @UserId INT = (SELECT UserId FROM dbo.Users WHERE UserGuid = @UserGuid);

    BEGIN TRANSACTION;
    DELETE FROM dbo.UserTotp WHERE UserId = @UserId;
    DELETE FROM dbo.UserWebAuthnCredentials WHERE UserId = @UserId;
    DELETE FROM dbo.UserRecoveryCodes WHERE UserId = @UserId;
    DELETE FROM dbo.MfaChallenges WHERE UserId = @UserId;
    COMMIT TRANSACTION;
END
GO

-- ---------------------------------------------------------------------------------------------
-- TOTP
-- ---------------------------------------------------------------------------------------------

-- Stores a new, unconfirmed secret (replacing any previous unconfirmed one). Refused when a
-- confirmed TOTP already exists: it must be removed first.
CREATE OR ALTER PROCEDURE dbo.sp_UserTotp_SetPending
    @UserGuid        UNIQUEIDENTIFIER,
    @SecretEncrypted VARBINARY(200)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @UserId INT = (SELECT UserId FROM dbo.Users WHERE UserGuid = @UserGuid);
    IF @UserId IS NULL
        THROW 50010, 'Unknown user.', 1;

    BEGIN TRANSACTION;

    IF EXISTS (SELECT 1 FROM dbo.UserTotp WITH (UPDLOCK, HOLDLOCK) WHERE UserId = @UserId AND ConfirmedAtUtc IS NOT NULL)
        THROW 50011, 'TOTP already enabled.', 1;

    DELETE FROM dbo.UserTotp WHERE UserId = @UserId;
    INSERT INTO dbo.UserTotp (UserId, SecretEncrypted) VALUES (@UserId, @SecretEncrypted);

    COMMIT TRANSACTION;
END
GO

-- Internal use only: the encrypted secret, never exposed by a view.
CREATE OR ALTER PROCEDURE dbo.sp_UserTotp_GetForAuth
    @UserGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    SELECT t.SecretEncrypted,
           CAST(CASE WHEN t.ConfirmedAtUtc IS NULL THEN 0 ELSE 1 END AS BIT) AS IsConfirmed,
           t.LastUsedStep
    FROM dbo.UserTotp t
    INNER JOIN dbo.Users u ON u.UserId = t.UserId
    WHERE u.UserGuid = @UserGuid;
END
GO

-- Confirms the pending secret with its first valid code. Returns Updated = 1 or 0.
CREATE OR ALTER PROCEDURE dbo.sp_UserTotp_Confirm
    @UserGuid UNIQUEIDENTIFIER,
    @Step     BIGINT
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE t
    SET ConfirmedAtUtc = SYSUTCDATETIME(),
        LastUsedStep = @Step
    FROM dbo.UserTotp t
    INNER JOIN dbo.Users u ON u.UserId = t.UserId
    WHERE u.UserGuid = @UserGuid
      AND t.ConfirmedAtUtc IS NULL;

    SELECT @@ROWCOUNT AS Updated;
END
GO

-- Atomically records the time step of an accepted code, only if it is newer than the last one:
-- the same code (or an older one) can never be used twice. Returns Updated = 1 or 0.
CREATE OR ALTER PROCEDURE dbo.sp_UserTotp_UseStep
    @UserGuid UNIQUEIDENTIFIER,
    @Step     BIGINT
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE t
    SET LastUsedStep = @Step
    FROM dbo.UserTotp t
    INNER JOIN dbo.Users u ON u.UserId = t.UserId
    WHERE u.UserGuid = @UserGuid
      AND t.ConfirmedAtUtc IS NOT NULL
      AND t.LastUsedStep < @Step;

    SELECT @@ROWCOUNT AS Updated;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_UserTotp_Delete
    @UserGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    DELETE t
    FROM dbo.UserTotp t
    INNER JOIN dbo.Users u ON u.UserId = t.UserId
    WHERE u.UserGuid = @UserGuid;
END
GO

-- ---------------------------------------------------------------------------------------------
-- WebAuthn
-- ---------------------------------------------------------------------------------------------

CREATE OR ALTER PROCEDURE dbo.sp_WebAuthnCredential_Create
    @UserGuid       UNIQUEIDENTIFIER,
    @CredentialId   VARBINARY(1023),
    @PublicKey      VARBINARY(MAX),
    @SignCount      BIGINT,
    @AaGuid         UNIQUEIDENTIFIER = NULL,
    @Name           NVARCHAR(100),
    @CredentialGuid UNIQUEIDENTIFIER OUTPUT
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Inserted TABLE (CredentialGuid UNIQUEIDENTIFIER);

    INSERT INTO dbo.UserWebAuthnCredentials (UserId, CredentialId, PublicKey, SignCount, AaGuid, Name)
    OUTPUT inserted.CredentialGuid INTO @Inserted
    SELECT u.UserId, @CredentialId, @PublicKey, @SignCount, @AaGuid, @Name
    FROM dbo.Users u
    WHERE u.UserGuid = @UserGuid;

    SELECT @CredentialGuid = CredentialGuid FROM @Inserted;
    IF @CredentialGuid IS NULL
        THROW 50012, 'Unknown user for WebAuthn credential.', 1;
END
GO

-- The user's credentials, without public keys: for the account page and for allow/exclude lists.
CREATE OR ALTER PROCEDURE dbo.sp_WebAuthnCredential_ListByUser
    @UserGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    SELECT c.CredentialGuid, c.CredentialId, c.Name, c.CreatedAtUtc, c.LastUsedAtUtc
    FROM dbo.UserWebAuthnCredentials c
    INNER JOIN dbo.Users u ON u.UserId = c.UserId
    WHERE u.UserGuid = @UserGuid
    ORDER BY c.CreatedAtUtc;
END
GO

-- Internal use only (assertion check): the public key and signature counter.
CREATE OR ALTER PROCEDURE dbo.sp_WebAuthnCredential_GetByCredentialId
    @CredentialId VARBINARY(1023)
AS
BEGIN
    SET NOCOUNT ON;

    SELECT u.UserGuid, c.CredentialGuid, c.PublicKey, c.SignCount
    FROM dbo.UserWebAuthnCredentials c
    INNER JOIN dbo.Users u ON u.UserId = c.UserId
    WHERE c.CredentialId = @CredentialId;
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_WebAuthnCredential_RecordUse
    @CredentialId VARBINARY(1023),
    @SignCount    BIGINT
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.UserWebAuthnCredentials
    SET SignCount = @SignCount,
        LastUsedAtUtc = SYSUTCDATETIME()
    WHERE CredentialId = @CredentialId;
END
GO

-- Returns Deleted = 1 or 0 (0: unknown credential or credential of another user).
CREATE OR ALTER PROCEDURE dbo.sp_WebAuthnCredential_Delete
    @UserGuid       UNIQUEIDENTIFIER,
    @CredentialGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    DELETE c
    FROM dbo.UserWebAuthnCredentials c
    INNER JOIN dbo.Users u ON u.UserId = c.UserId
    WHERE u.UserGuid = @UserGuid
      AND c.CredentialGuid = @CredentialGuid;

    SELECT @@ROWCOUNT AS Deleted;
END
GO

-- ---------------------------------------------------------------------------------------------
-- Recovery codes
-- ---------------------------------------------------------------------------------------------

-- Replaces all the user's codes (an empty list just removes them).
CREATE OR ALTER PROCEDURE dbo.sp_RecoveryCodes_Replace
    @UserGuid   UNIQUEIDENTIFIER,
    @CodeHashes dbo.udt_HashList READONLY
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @UserId INT = (SELECT UserId FROM dbo.Users WHERE UserGuid = @UserGuid);
    IF @UserId IS NULL
        THROW 50013, 'Unknown user.', 1;

    BEGIN TRANSACTION;
    DELETE FROM dbo.UserRecoveryCodes WHERE UserId = @UserId;
    INSERT INTO dbo.UserRecoveryCodes (UserId, CodeHash)
    SELECT @UserId, Hash FROM @CodeHashes;
    COMMIT TRANSACTION;
END
GO

-- Atomically burns one unused code. Returns Used = 1 or 0.
CREATE OR ALTER PROCEDURE dbo.sp_RecoveryCode_Use
    @UserGuid UNIQUEIDENTIFIER,
    @CodeHash CHAR(64)
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE TOP (1) r
    SET UsedAtUtc = SYSUTCDATETIME()
    FROM dbo.UserRecoveryCodes r
    INNER JOIN dbo.Users u ON u.UserId = r.UserId
    WHERE u.UserGuid = @UserGuid
      AND r.CodeHash = @CodeHash
      AND r.UsedAtUtc IS NULL;

    SELECT @@ROWCOUNT AS Used;
END
GO

-- ---------------------------------------------------------------------------------------------
-- Challenges
-- ---------------------------------------------------------------------------------------------

-- Pending login: the password was right, the second factor is awaited. Expired challenges are
-- purged on the way.
CREATE OR ALTER PROCEDURE dbo.sp_MfaChallenge_CreateLogin
    @TokenHash       CHAR(64),
    @UserGuid        UNIQUEIDENTIFIER,
    @IsPersistent    BIT,
    @LifetimeSeconds INT
AS
BEGIN
    SET NOCOUNT ON;

    DELETE FROM dbo.MfaChallenges WHERE ExpiresAtUtc < SYSUTCDATETIME();

    INSERT INTO dbo.MfaChallenges (Purpose, TokenHash, UserId, IsPersistent, ExpiresAtUtc)
    SELECT 'login', @TokenHash, u.UserId, @IsPersistent, DATEADD(SECOND, @LifetimeSeconds, SYSUTCDATETIME())
    FROM dbo.Users u
    WHERE u.UserGuid = @UserGuid;

    IF @@ROWCOUNT <> 1
        THROW 50014, 'Unknown user for MFA challenge.', 1;
END
GO

-- The pending login, if still valid: not expired, fewer than @MaxAttempts failures, user active.
CREATE OR ALTER PROCEDURE dbo.sp_MfaChallenge_GetLogin
    @TokenHash   CHAR(64),
    @MaxAttempts INT
AS
BEGIN
    SET NOCOUNT ON;

    SELECT u.UserGuid, c.IsPersistent, c.OptionsJson
    FROM dbo.MfaChallenges c
    INNER JOIN dbo.Users u ON u.UserId = c.UserId
    WHERE c.TokenHash = @TokenHash
      AND c.Purpose = 'login'
      AND c.ExpiresAtUtc > SYSUTCDATETIME()
      AND c.FailedAttempts < @MaxAttempts
      AND u.IsActive = 1;
END
GO

-- Stores the WebAuthn assertion options issued for a pending login.
CREATE OR ALTER PROCEDURE dbo.sp_MfaChallenge_SetOptions
    @TokenHash   CHAR(64),
    @OptionsJson NVARCHAR(MAX)
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.MfaChallenges
    SET OptionsJson = @OptionsJson
    WHERE TokenHash = @TokenHash
      AND Purpose = 'login';
END
GO

CREATE OR ALTER PROCEDURE dbo.sp_MfaChallenge_RegisterFailure
    @TokenHash CHAR(64)
AS
BEGIN
    SET NOCOUNT ON;

    UPDATE dbo.MfaChallenges
    SET FailedAttempts = FailedAttempts + 1
    WHERE TokenHash = @TokenHash;
END
GO

-- Removes the pending login. Returns Consumed = 1 or 0, so that two concurrent successful
-- verifications cannot both open a session.
CREATE OR ALTER PROCEDURE dbo.sp_MfaChallenge_Consume
    @TokenHash CHAR(64)
AS
BEGIN
    SET NOCOUNT ON;

    DELETE FROM dbo.MfaChallenges
    WHERE TokenHash = @TokenHash
      AND Purpose = 'login'
      AND ExpiresAtUtc > SYSUTCDATETIME();

    SELECT @@ROWCOUNT AS Consumed;
END
GO

-- Pending WebAuthn registration: one per user, replacing any previous one.
CREATE OR ALTER PROCEDURE dbo.sp_MfaChallenge_SetRegistration
    @UserGuid        UNIQUEIDENTIFIER,
    @OptionsJson     NVARCHAR(MAX),
    @LifetimeSeconds INT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @UserId INT = (SELECT UserId FROM dbo.Users WHERE UserGuid = @UserGuid);
    IF @UserId IS NULL
        THROW 50015, 'Unknown user.', 1;

    BEGIN TRANSACTION;
    DELETE FROM dbo.MfaChallenges
    WHERE ExpiresAtUtc < SYSUTCDATETIME()
       OR (UserId = @UserId AND Purpose = 'webauthn-register');

    INSERT INTO dbo.MfaChallenges (Purpose, UserId, OptionsJson, ExpiresAtUtc)
    VALUES ('webauthn-register', @UserId, @OptionsJson, DATEADD(SECOND, @LifetimeSeconds, SYSUTCDATETIME()));
    COMMIT TRANSACTION;
END
GO

-- Takes (reads and removes) the pending registration: its options can only be used once.
-- No row when there is none or it has expired.
CREATE OR ALTER PROCEDURE dbo.sp_MfaChallenge_TakeRegistration
    @UserGuid UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @Taken TABLE (OptionsJson NVARCHAR(MAX), ExpiresAtUtc DATETIME2);

    DELETE c
    OUTPUT deleted.OptionsJson, deleted.ExpiresAtUtc INTO @Taken
    FROM dbo.MfaChallenges c
    INNER JOIN dbo.Users u ON u.UserId = c.UserId
    WHERE u.UserGuid = @UserGuid
      AND c.Purpose = 'webauthn-register';

    SELECT OptionsJson FROM @Taken WHERE ExpiresAtUtc > SYSUTCDATETIME();
END
GO
