IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'Applications')
BEGIN
    CREATE TABLE dbo.Applications
    (
        ApplicationId    INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_Applications PRIMARY KEY,
        ApplicationGuid  UNIQUEIDENTIFIER   NOT NULL CONSTRAINT DF_Applications_ApplicationGuid DEFAULT NEWID(),
        Name             NVARCHAR(200)      NOT NULL,
        Url              NVARCHAR(500)      NOT NULL,
        ClientId         NVARCHAR(100)      NOT NULL,
        ClientSecretHash NVARCHAR(500)      NOT NULL,
        WebhookUrl       NVARCHAR(500)      NULL,
        IsActive         BIT                NOT NULL CONSTRAINT DF_Applications_IsActive DEFAULT (1),
        CreatedAtUtc     DATETIME2          NOT NULL CONSTRAINT DF_Applications_CreatedAtUtc DEFAULT SYSUTCDATETIME(),
        ModifiedAtUtc    DATETIME2          NULL,
        CONSTRAINT UQ_Applications_ApplicationGuid UNIQUE (ApplicationGuid),
        CONSTRAINT UQ_Applications_ClientId UNIQUE (ClientId)
    );
END
GO
