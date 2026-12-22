-- CREATE OR REPLACE VIEW can only add columns at the end. Functions returning SETOF a view follow
-- its new columns by themselves.

-- Never selects client_secret_hash: only sp_application_get_secret_hash_by_client_id may read it.
CREATE OR REPLACE VIEW vw_applications AS
    SELECT
        application_id,
        application_guid,
        name,
        url,
        client_id,
        webhook_url,
        is_active,
        allow_user_api,
        created_at_utc,
        modified_at_utc
    FROM applications;

CREATE OR REPLACE VIEW vw_application_redirect_uris AS
    SELECT
        r.application_redirect_uri_id,
        r.application_id,
        a.application_guid,
        r.redirect_uri,
        r.created_at_utc
    FROM application_redirect_uris r
    INNER JOIN applications a ON a.application_id = r.application_id;

-- mfa_enabled: a confirmed TOTP or at least one WebAuthn credential.
-- Never selects password_hash: only sp_user_get_by_email_for_auth (internal use) may read it.
CREATE OR REPLACE VIEW vw_users AS
    SELECT
        u.user_id,
        u.user_guid,
        u.last_name,
        u.first_name,
        u.licence_number,
        u.email,
        u.is_active,
        u.is_admin,
        u.created_at_utc,
        u.modified_at_utc,
        (   EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = u.user_id AND t.confirmed_at_utc IS NOT NULL)
         OR EXISTS (SELECT 1 FROM user_webauthn_credentials c WHERE c.user_id = u.user_id)) AS mfa_enabled
    FROM users u;
