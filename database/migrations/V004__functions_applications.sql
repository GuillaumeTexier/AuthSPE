-- A function call is atomic: an error undoes everything it did.

-- ILIKE pattern for "contains this text": the wildcards typed by the user are taken literally.
CREATE OR REPLACE FUNCTION fn_contains_pattern(p_text text)
RETURNS text LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT '%' || replace(replace(replace(p_text, '\', '\\'), '%', '\%'), '_', '\_') || '%';
$$;

CREATE OR REPLACE FUNCTION sp_application_create(
    p_name               text,
    p_url                text,
    p_client_id          text,
    p_client_secret_hash text,
    p_webhook_url        text,
    p_allow_user_api     boolean,
    p_redirect_uris      text[])
RETURNS uuid LANGUAGE plpgsql AS $$
DECLARE
    v_application_id   integer;
    v_application_guid uuid;
BEGIN
    INSERT INTO applications (name, url, client_id, client_secret_hash, webhook_url, allow_user_api)
    VALUES (p_name, p_url, p_client_id, p_client_secret_hash, p_webhook_url, p_allow_user_api)
    RETURNING application_id, application_guid INTO v_application_id, v_application_guid;

    INSERT INTO application_redirect_uris (application_id, redirect_uri)
    SELECT v_application_id, uri FROM unnest(p_redirect_uris) AS uri;

    RETURN v_application_guid;
END;
$$;

-- The application row (vw_applications, no secret) and its redirect URIs, in one row.
CREATE OR REPLACE FUNCTION sp_application_get_by_guid(p_application_guid uuid)
RETURNS TABLE (
    application_id   integer,
    application_guid uuid,
    name             varchar,
    url              varchar,
    client_id        varchar,
    webhook_url      varchar,
    is_active        boolean,
    allow_user_api   boolean,
    created_at_utc   timestamptz,
    modified_at_utc  timestamptz,
    redirect_uris    text[])
LANGUAGE sql STABLE AS $$
    SELECT a.application_id, a.application_guid, a.name, a.url, a.client_id, a.webhook_url,
           a.is_active, a.allow_user_api, a.created_at_utc, a.modified_at_utc,
           ARRAY(SELECT r.redirect_uri::text
                 FROM vw_application_redirect_uris r
                 WHERE r.application_id = a.application_id
                 ORDER BY r.application_redirect_uri_id)
    FROM vw_applications a
    WHERE a.application_guid = p_application_guid;
$$;

-- Used by /oauth/authorize. Same row as sp_application_get_by_guid.
CREATE OR REPLACE FUNCTION sp_application_get_by_client_id(p_client_id text)
RETURNS TABLE (
    application_id   integer,
    application_guid uuid,
    name             varchar,
    url              varchar,
    client_id        varchar,
    webhook_url      varchar,
    is_active        boolean,
    allow_user_api   boolean,
    created_at_utc   timestamptz,
    modified_at_utc  timestamptz,
    redirect_uris    text[])
LANGUAGE sql STABLE AS $$
    SELECT found.*
    FROM vw_applications a
    CROSS JOIN LATERAL sp_application_get_by_guid(a.application_guid) found
    WHERE a.client_id = p_client_id;
$$;

CREATE OR REPLACE FUNCTION sp_application_update(
    p_application_guid uuid,
    p_name             text,
    p_url              text,
    p_webhook_url      text,
    p_is_active        boolean,
    p_allow_user_api   boolean)
RETURNS void LANGUAGE sql AS $$
    UPDATE applications
    SET name = p_name,
        url = p_url,
        webhook_url = p_webhook_url,
        is_active = p_is_active,
        allow_user_api = p_allow_user_api,
        modified_at_utc = clock_timestamp()
    WHERE application_guid = p_application_guid;
$$;

-- Deliberately separate from sp_application_update: regenerating a secret is a distinct, sensitive action.
CREATE OR REPLACE FUNCTION sp_application_regenerate_secret(
    p_application_guid       uuid,
    p_new_client_secret_hash text)
RETURNS void LANGUAGE sql AS $$
    UPDATE applications
    SET client_secret_hash = p_new_client_secret_hash,
        modified_at_utc = clock_timestamp()
    WHERE application_guid = p_application_guid;
$$;

-- Internal use only (OAuth2 token endpoint): the only function that returns client_secret_hash.
CREATE OR REPLACE FUNCTION sp_application_get_secret_hash_by_client_id(p_client_id text)
RETURNS TABLE (
    application_guid   uuid,
    client_id          varchar,
    client_secret_hash varchar,
    is_active          boolean,
    allow_user_api     boolean)
LANGUAGE sql STABLE AS $$
    SELECT a.application_guid, a.client_id, a.client_secret_hash, a.is_active, a.allow_user_api
    FROM applications a
    WHERE a.client_id = p_client_id;
$$;

CREATE OR REPLACE FUNCTION sp_application_search(
    p_name_filter text,
    p_is_active   boolean,
    p_page_number integer,
    p_page_size   integer)
RETURNS SETOF vw_applications LANGUAGE sql STABLE AS $$
    SELECT *
    FROM vw_applications a
    WHERE (p_name_filter IS NULL OR a.name ILIKE fn_contains_pattern(p_name_filter))
      AND (p_is_active IS NULL OR a.is_active = p_is_active)
    ORDER BY a.name, a.application_id
    OFFSET (p_page_number::bigint - 1) * p_page_size
    LIMIT p_page_size;
$$;

CREATE OR REPLACE FUNCTION sp_application_delete(p_application_guid uuid)
RETURNS void LANGUAGE sql AS $$
    UPDATE applications
    SET is_active = false,
        modified_at_utc = clock_timestamp()
    WHERE application_guid = p_application_guid;
$$;
