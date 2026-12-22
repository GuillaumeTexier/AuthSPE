CREATE OR REPLACE FUNCTION sp_user_create(
    p_first_name         text,
    p_last_name          text,
    p_licence_number     text,
    p_email              text,
    p_password_hash      text,
    p_password_algorithm text)
RETURNS uuid LANGUAGE plpgsql AS $$
DECLARE
    v_user_guid uuid;
BEGIN
    INSERT INTO users (first_name, last_name, licence_number, email, password_hash, password_algorithm)
    VALUES (p_first_name, p_last_name, p_licence_number, p_email, p_password_hash, p_password_algorithm)
    RETURNING user_guid INTO v_user_guid;

    PERFORM sp_webhook_enqueue_user_event(v_user_guid, 'user-created');

    RETURN v_user_guid;
END;
$$;

CREATE OR REPLACE FUNCTION sp_user_get_by_guid(p_user_guid uuid)
RETURNS SETOF vw_users LANGUAGE sql STABLE AS $$
    SELECT * FROM vw_users WHERE user_guid = p_user_guid;
$$;

-- Internal use only (login): the only function that returns password_hash.
CREATE OR REPLACE FUNCTION sp_user_get_by_email_for_auth(p_email text)
RETURNS TABLE (
    user_id            integer,
    user_guid          uuid,
    first_name         varchar,
    last_name          varchar,
    email              varchar,
    password_hash      varchar,
    password_algorithm varchar,
    is_active          boolean,
    is_admin           boolean)
LANGUAGE sql STABLE AS $$
    SELECT u.user_id, u.user_guid, u.first_name, u.last_name, u.email, u.password_hash,
           u.password_algorithm, u.is_active, u.is_admin
    FROM users u
    WHERE lower(u.email) = lower(p_email);
$$;

-- Notifies only when something the applications can see actually changed (a change of case in a
-- name or an email counts).
CREATE OR REPLACE FUNCTION sp_user_update(
    p_user_guid      uuid,
    p_first_name     text,
    p_last_name      text,
    p_licence_number text,
    p_email          text,
    p_is_active      boolean)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_changed boolean;
BEGIN
    -- An empty licence number and none at all are the same thing to the applications.
    SELECT (first_name, last_name, COALESCE(licence_number, ''), email, is_active)
           IS DISTINCT FROM (p_first_name, p_last_name, COALESCE(p_licence_number, ''), p_email, p_is_active)
    INTO v_changed
    FROM users
    WHERE user_guid = p_user_guid
    FOR UPDATE;

    UPDATE users
    SET first_name = p_first_name,
        last_name = p_last_name,
        licence_number = p_licence_number,
        email = p_email,
        is_active = p_is_active,
        modified_at_utc = clock_timestamp()
    WHERE user_guid = p_user_guid;

    IF v_changed THEN
        PERFORM sp_webhook_enqueue_user_event(p_user_guid, 'user-updated');
    END IF;
END;
$$;

-- Deliberately separate from sp_user_update: changing a password is a distinct, sensitive action.
CREATE OR REPLACE FUNCTION sp_user_update_password(
    p_user_guid          uuid,
    p_password_hash      text,
    p_password_algorithm text)
RETURNS void LANGUAGE sql AS $$
    UPDATE users
    SET password_hash = p_password_hash,
        password_algorithm = p_password_algorithm,
        modified_at_utc = clock_timestamp()
    WHERE user_guid = p_user_guid;
$$;

-- Deliberately separate from sp_user_update: the user API opened to client applications
-- (client_credentials) can modify a user but must never be able to grant admin rights.
CREATE OR REPLACE FUNCTION sp_user_set_admin(p_user_guid uuid, p_is_admin boolean)
RETURNS void LANGUAGE sql AS $$
    UPDATE users
    SET is_admin = p_is_admin,
        modified_at_utc = clock_timestamp()
    WHERE user_guid = p_user_guid;
$$;

CREATE OR REPLACE FUNCTION sp_user_search(
    p_search_text text,
    p_is_active   boolean,
    p_page_number integer,
    p_page_size   integer)
RETURNS SETOF vw_users LANGUAGE sql STABLE AS $$
    SELECT *
    FROM vw_users u
    WHERE (p_search_text IS NULL
           OR u.last_name ILIKE fn_contains_pattern(p_search_text)
           OR u.first_name ILIKE fn_contains_pattern(p_search_text)
           OR u.email ILIKE fn_contains_pattern(p_search_text)
           OR u.licence_number ILIKE fn_contains_pattern(p_search_text))
      AND (p_is_active IS NULL OR u.is_active = p_is_active)
    ORDER BY u.last_name, u.first_name, u.user_id
    OFFSET (p_page_number::bigint - 1) * p_page_size
    LIMIT p_page_size;
$$;

-- "Delete" deactivates the account: a change the applications must hear about.
CREATE OR REPLACE FUNCTION sp_user_delete(p_user_guid uuid)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    UPDATE users
    SET is_active = false,
        modified_at_utc = clock_timestamp()
    WHERE user_guid = p_user_guid
      AND is_active;

    IF FOUND THEN
        PERFORM sp_webhook_enqueue_user_event(p_user_guid, 'user-updated');
    END IF;
END;
$$;
