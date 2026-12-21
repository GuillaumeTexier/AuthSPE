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
        CreatedAtUtc,
        ModifiedAtUtc
    FROM dbo.Applications;
GO

CREATE OR ALTER VIEW dbo.vw_ApplicationRedirectUris
AS
    SELECT
        r.ApplicationRedirectUriId,
        r.ApplicationId,
        a.ApplicationGuid,
        r.RedirectUri,
        r.CreatedAtUtc
    FROM dbo.ApplicationRedirectUris r
    INNER JOIN dbo.Applications a ON a.ApplicationId = r.ApplicationId;
GO
