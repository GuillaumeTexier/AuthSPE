IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'ApplicationRedirectUris')
BEGIN
    CREATE TABLE dbo.ApplicationRedirectUris
    (
        ApplicationRedirectUriId INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_ApplicationRedirectUris PRIMARY KEY,
        ApplicationId            INT                NOT NULL,
        RedirectUri              NVARCHAR(500)      NOT NULL,
        CreatedAtUtc             DATETIME2          NOT NULL CONSTRAINT DF_ApplicationRedirectUris_CreatedAtUtc DEFAULT SYSUTCDATETIME(),
        CONSTRAINT FK_ApplicationRedirectUris_Applications FOREIGN KEY (ApplicationId)
            REFERENCES dbo.Applications (ApplicationId) ON DELETE CASCADE,
        CONSTRAINT UQ_ApplicationRedirectUris_App_Uri UNIQUE (ApplicationId, RedirectUri)
    );
END
GO
