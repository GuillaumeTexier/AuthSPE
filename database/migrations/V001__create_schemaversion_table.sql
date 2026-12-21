-- Tracks which migration scripts have already been applied.
IF NOT EXISTS (SELECT 1 FROM sys.tables WHERE name = 'SchemaVersion')
BEGIN
    CREATE TABLE dbo.SchemaVersion
    (
        ScriptName   NVARCHAR(255) NOT NULL PRIMARY KEY,
        AppliedAtUtc DATETIME2     NOT NULL CONSTRAINT DF_SchemaVersion_AppliedAtUtc DEFAULT SYSUTCDATETIME()
    );
END
GO
