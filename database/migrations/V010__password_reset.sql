-- Forgotten password: single-use links sent by email. Only the SHA-256 hash of a link's token is
-- stored. The table can hold several live links for one user: asking for a new one does not cancel
-- the others (anyone may ask, for any address); using one cancels them all.
CREATE TABLE password_resets
(
    password_reset_id bigint       GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_password_resets PRIMARY KEY,
    token_hash        varchar(64)  NOT NULL,
    user_id           integer      NOT NULL,
    -- Address the link was sent to: the link dies if the account's email changes.
    email             varchar(256) NOT NULL,
    created_at_utc    timestamptz  NOT NULL DEFAULT clock_timestamp(),
    expires_at_utc    timestamptz  NOT NULL,
    -- Used, or cancelled by a password change.
    consumed_at_utc   timestamptz  NULL,
    CONSTRAINT uq_password_resets_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_password_resets_users FOREIGN KEY (user_id)
        REFERENCES users (user_id) ON DELETE CASCADE
);

CREATE INDEX ix_password_resets_user_id ON password_resets (user_id, created_at_utc);
CREATE INDEX ix_password_resets_expires_at_utc ON password_resets (expires_at_utc);

-- False, and nothing stored, when the user is unknown or inactive or already got p_max_per_hour
-- links in the last hour. Links expired for more than a day are purged on the way.
CREATE OR REPLACE FUNCTION sp_password_reset_create(
    p_user_guid        uuid,
    p_token_hash       text,
    p_lifetime_seconds integer,
    p_max_per_hour     integer)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    v_now     timestamptz;
    v_user_id integer;
    v_email   varchar;
BEGIN
    DELETE FROM password_resets
    WHERE password_reset_id IN (
        SELECT password_reset_id
        FROM password_resets
        WHERE expires_at_utc < clock_timestamp() - interval '1 day'
        FOR UPDATE SKIP LOCKED);

    -- The user row is locked: concurrent requests are counted one after the other.
    SELECT user_id, email INTO v_user_id, v_email
    FROM users
    WHERE user_guid = p_user_guid
      AND is_active
    FOR UPDATE;

    IF v_user_id IS NULL THEN
        RETURN false;
    END IF;

    v_now := clock_timestamp();
    IF (SELECT count(*)
        FROM password_resets
        WHERE user_id = v_user_id
          AND created_at_utc > v_now - interval '1 hour') >= p_max_per_hour THEN
        RETURN false;
    END IF;

    INSERT INTO password_resets (token_hash, user_id, email, created_at_utc, expires_at_utc)
    VALUES (p_token_hash, v_user_id, v_email, v_now, v_now + make_interval(secs => p_lifetime_seconds));
    RETURN true;
END;
$$;

-- Lets the API refuse a bad link before computing a costly password hash. Not a guarantee: only
-- sp_password_reset_complete decides.
CREATE OR REPLACE FUNCTION sp_password_reset_is_valid(p_token_hash text)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1
        FROM password_resets r
        INNER JOIN users u ON u.user_id = r.user_id
        WHERE r.token_hash = p_token_hash
          AND r.consumed_at_utc IS NULL
          AND r.expires_at_utc > clock_timestamp()
          AND u.is_active
          AND lower(u.email) = lower(r.email));
$$;

-- Uses the link: sets the password, cancels the user's other links and closes everything opened
-- with the old password (sessions, logins awaiting a second factor, unused authorization codes).
-- The second factors themselves are kept. Returns no row, and changes nothing, when the link is
-- unknown, used, expired, or no longer matches the account.
CREATE OR REPLACE FUNCTION sp_password_reset_complete(
    p_token_hash         text,
    p_password_hash      text,
    p_password_algorithm text)
RETURNS TABLE (user_guid uuid, first_name varchar, email varchar, mfa_enabled boolean)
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
    SELECT u.user_guid, u.first_name, u.email, u.mfa_enabled
    FROM vw_users u
    WHERE u.user_id = v_user_id;
END;
$$;

-- Password set by an administrator: links already sent must not be able to replace it.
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

    UPDATE password_resets
    SET consumed_at_utc = clock_timestamp()
    WHERE user_id = (SELECT user_id FROM users WHERE user_guid = p_user_guid)
      AND consumed_at_utc IS NULL;
$$;
