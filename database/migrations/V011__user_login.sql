-- Users sign in with a login of their own ("prenom.nom" by default) instead of their email, which
-- several accounts (a parent and their children) may now share.

-- ---------------------------------------------------------------------------------------------
-- Default login
-- ---------------------------------------------------------------------------------------------

-- One part of a default login: no accent, lower case, apostrophes dropped, anything else that is
-- not a letter or a digit becomes a single hyphen. "Élodie" -> "elodie", "D'Arc" -> "darc",
-- "Le Gall" -> "le-gall". Accents go first: what remains is ASCII, lowered the same way everywhere.
CREATE FUNCTION fn_login_part(p_name text)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT trim(BOTH '-' FROM regexp_replace(
        regexp_replace(
            lower(translate(
                replace(replace(replace(replace(replace(
                    regexp_replace(normalize(COALESCE(p_name, ''), NFD), '[\u0300-\u036f]', '', 'g'),
                    'œ', 'oe'), 'Œ', 'oe'), 'æ', 'ae'), 'Æ', 'ae'), 'ß', 'ss'),
                'øØłŁđĐ', 'oolldd') COLLATE "C"),
            '[''’ʼ`]', '', 'g'),
        '[^abcdefghijklmnopqrstuvwxyz0123456789]+', '-', 'g'));
$$;

-- "prenom.nom", cut so that a number still fits; "utilisateur" when the names give nothing usable.
CREATE FUNCTION fn_login_base(p_first_name text, p_last_name text)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN length(candidate) >= 3 THEN candidate ELSE 'utilisateur' END
    FROM (SELECT rtrim(left(concat_ws('.',
                     NULLIF(fn_login_part(p_first_name), ''),
                     NULLIF(fn_login_part(p_last_name), '')), 90), '.-') AS candidate) c;
$$;

ALTER TABLE users ADD COLUMN login varchar(100) NULL;

-- First free login for these names: jean.dupont, jean.dupont2, jean.dupont3... The lock, held until
-- the end of the transaction, keeps two simultaneous creations from choosing the same one.
CREATE FUNCTION fn_login_available(p_first_name text, p_last_name text)
RETURNS text LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    v_base   text := fn_login_base(p_first_name, p_last_name);
    v_login  text := v_base;
    v_number integer := 1;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('authspe.users.login', 0));

    WHILE EXISTS (SELECT 1 FROM users WHERE login = v_login) LOOP
        v_number := v_number + 1;
        v_login := v_base || v_number;
    END LOOP;

    RETURN v_login;
END;
$$;

-- Existing accounts: the oldest one gets the login without a number.
DO $$
DECLARE
    v_user record;
BEGIN
    FOR v_user IN SELECT user_id, first_name, last_name FROM users ORDER BY user_id LOOP
        UPDATE users
        SET login = fn_login_available(v_user.first_name, v_user.last_name)
        WHERE user_id = v_user.user_id;
    END LOOP;
END;
$$;

-- Always stored in lower case (the API normalizes what is typed): a plain unique index is enough.
-- No "@": a login can never be mistaken for an email.
ALTER TABLE users
    ALTER COLUMN login SET NOT NULL,
    ADD CONSTRAINT uq_users_login UNIQUE (login),
    ADD CONSTRAINT ck_users_login CHECK (
        length(login) >= 3 AND login COLLATE "C" ~ '^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$');

-- Any row inserted without a login gets the default one (sp_user_create, import-from-sqlserver).
CREATE FUNCTION fn_users_default_login()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.login := fn_login_available(NEW.first_name, NEW.last_name);
    RETURN NEW;
END;
$$;

CREATE TRIGGER tr_users_default_login
    BEFORE INSERT ON users
    FOR EACH ROW WHEN (NEW.login IS NULL)
    EXECUTE FUNCTION fn_users_default_login();

-- ---------------------------------------------------------------------------------------------
-- The email is only a contact address now
-- ---------------------------------------------------------------------------------------------

DROP INDEX uq_users_email;
CREATE INDEX ix_users_email ON users (lower(email));

-- Never selects password_hash: only sp_user_get_by_login_for_auth (internal use) may read it.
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
         OR EXISTS (SELECT 1 FROM user_webauthn_credentials c WHERE c.user_id = u.user_id)) AS mfa_enabled,
        u.login
    FROM users u;

-- ---------------------------------------------------------------------------------------------
-- Users
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION sp_user_create(text, text, text, text, text, text);

-- A null p_login asks for the default one; the login actually given is returned.
CREATE FUNCTION sp_user_create(
    p_first_name         text,
    p_last_name          text,
    p_licence_number     text,
    p_email              text,
    p_login              text,
    p_password_hash      text,
    p_password_algorithm text)
RETURNS TABLE (user_guid uuid, login varchar) LANGUAGE plpgsql AS $$
#variable_conflict use_column
DECLARE
    v_user_guid uuid;
    v_login     varchar;
BEGIN
    INSERT INTO users (first_name, last_name, licence_number, email, login, password_hash, password_algorithm)
    VALUES (p_first_name, p_last_name, p_licence_number, p_email, p_login, p_password_hash, p_password_algorithm)
    RETURNING users.user_guid, users.login INTO v_user_guid, v_login;

    PERFORM sp_webhook_enqueue_user_event(v_user_guid, 'user-created');

    RETURN QUERY SELECT v_user_guid, v_login;
END;
$$;

DROP FUNCTION sp_user_get_by_email_for_auth(text);

-- Internal use only (login): the only function that returns password_hash.
CREATE FUNCTION sp_user_get_by_login_for_auth(p_login text)
RETURNS TABLE (
    user_id            integer,
    user_guid          uuid,
    first_name         varchar,
    last_name          varchar,
    email              varchar,
    login              varchar,
    password_hash      varchar,
    password_algorithm varchar,
    is_active          boolean,
    is_admin           boolean)
LANGUAGE sql STABLE AS $$
    SELECT u.user_id, u.user_guid, u.first_name, u.last_name, u.email, u.login, u.password_hash,
           u.password_algorithm, u.is_active, u.is_admin
    FROM users u
    WHERE u.login = p_login;
$$;

-- Every active account of an address: a parent and their children.
CREATE FUNCTION sp_user_list_active_by_email(p_email text)
RETURNS SETOF vw_users LANGUAGE sql STABLE AS $$
    SELECT *
    FROM vw_users u
    WHERE lower(u.email) = lower(p_email)
      AND u.is_active
    ORDER BY u.user_id;
$$;

DROP FUNCTION sp_user_update(uuid, text, text, text, text, boolean);

-- Notifies only when something the applications can see actually changed (a change of case in a
-- name or an email counts). A null p_login keeps the current one.
CREATE FUNCTION sp_user_update(
    p_user_guid      uuid,
    p_first_name     text,
    p_last_name      text,
    p_licence_number text,
    p_email          text,
    p_login          text,
    p_is_active      boolean)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_changed boolean;
BEGIN
    -- An empty licence number and none at all are the same thing to the applications.
    SELECT (first_name, last_name, COALESCE(licence_number, ''), email, login, is_active)
           IS DISTINCT FROM (p_first_name, p_last_name, COALESCE(p_licence_number, ''), p_email,
                             COALESCE(p_login, login), p_is_active)
    INTO v_changed
    FROM users
    WHERE user_guid = p_user_guid
    FOR UPDATE;

    UPDATE users
    SET first_name = p_first_name,
        last_name = p_last_name,
        licence_number = p_licence_number,
        email = p_email,
        login = COALESCE(p_login, login),
        is_active = p_is_active,
        modified_at_utc = clock_timestamp()
    WHERE user_guid = p_user_guid;

    IF v_changed THEN
        PERFORM sp_webhook_enqueue_user_event(p_user_guid, 'user-updated');
    END IF;
END;
$$;

-- "Mon compte": the user changes their own login, and nothing else.
CREATE FUNCTION sp_user_update_login(p_user_guid uuid, p_login text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    UPDATE users
    SET login = p_login,
        modified_at_utc = clock_timestamp()
    WHERE user_guid = p_user_guid
      AND login <> p_login;

    IF FOUND THEN
        PERFORM sp_webhook_enqueue_user_event(p_user_guid, 'user-updated');
    END IF;
END;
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
           OR u.login ILIKE fn_contains_pattern(p_search_text)
           OR u.email ILIKE fn_contains_pattern(p_search_text)
           OR u.licence_number ILIKE fn_contains_pattern(p_search_text))
      AND (p_is_active IS NULL OR u.is_active = p_is_active)
    ORDER BY u.last_name, u.first_name, u.user_id
    OFFSET (p_page_number::bigint - 1) * p_page_size
    LIMIT p_page_size;
$$;

-- ---------------------------------------------------------------------------------------------
-- Per-account lock: counted by login
-- ---------------------------------------------------------------------------------------------

DROP FUNCTION sp_mfa_challenge_get_login(text, integer);

-- The pending login, if still valid: not expired, fewer than p_max_attempts failures, user active.
-- The user's login is returned because second-factor failures count against the same per-account
-- lock as password failures.
CREATE FUNCTION sp_mfa_challenge_get_login(p_token_hash text, p_max_attempts integer)
RETURNS TABLE (user_guid uuid, login varchar, is_persistent boolean, options_json text)
LANGUAGE sql STABLE AS $$
    SELECT u.user_guid, u.login, c.is_persistent, c.options_json
    FROM mfa_challenges c
    INNER JOIN users u ON u.user_id = c.user_id
    WHERE c.token_hash = p_token_hash
      AND c.purpose = 'login'
      AND c.expires_at_utc > clock_timestamp()
      AND c.failed_attempts < p_max_attempts
      AND u.is_active;
$$;

DROP FUNCTION sp_password_reset_complete(text, text, text);

-- Same as in V010, and also returns the login (to lift its lock, and for the confirmation email).
CREATE FUNCTION sp_password_reset_complete(
    p_token_hash         text,
    p_password_hash      text,
    p_password_algorithm text)
RETURNS TABLE (user_guid uuid, first_name varchar, email varchar, login varchar, mfa_enabled boolean)
LANGUAGE plpgsql AS $$
#variable_conflict use_column
DECLARE
    v_now     timestamptz;
    v_user_id integer;
BEGIN
    -- The user row is locked first, as in sp_password_reset_create: same order, no deadlock, and
    -- two uses of the same link run in turn.
    SELECT u.user_id INTO v_user_id
    FROM users u
    WHERE u.user_id = (SELECT r.user_id FROM password_resets r WHERE r.token_hash = p_token_hash)
    FOR UPDATE;

    IF v_user_id IS NULL OR NOT sp_password_reset_is_valid(p_token_hash) THEN
        RETURN;
    END IF;

    v_now := clock_timestamp();

    UPDATE users
    SET password_hash = p_password_hash,
        password_algorithm = p_password_algorithm,
        modified_at_utc = v_now
    WHERE user_id = v_user_id;

    UPDATE password_resets SET consumed_at_utc = v_now WHERE user_id = v_user_id AND consumed_at_utc IS NULL;
    UPDATE sessions SET revoked_at_utc = v_now WHERE user_id = v_user_id AND revoked_at_utc IS NULL;
    UPDATE authorization_codes SET consumed_at_utc = v_now WHERE user_id = v_user_id AND consumed_at_utc IS NULL;
    DELETE FROM mfa_challenges WHERE user_id = v_user_id;

    RETURN QUERY
    SELECT u.user_guid, u.first_name, u.email, u.login, u.mfa_enabled
    FROM vw_users u
    WHERE u.user_id = v_user_id;
END;
$$;
