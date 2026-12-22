-- Expiries are computed by PostgreSQL (not passed in) so that creation, validation, consumption and
-- revocation all use the same clock. Purges skip rows locked by another call: they never wait for
-- each other, hence never deadlock.

-- ---------------------------------------------------------------------------------------------
-- Authorization codes
-- ---------------------------------------------------------------------------------------------

-- Codes expired for more than an hour are purged on the way.
CREATE OR REPLACE FUNCTION sp_authorization_code_create(
    p_code_hash        text,
    p_client_id        text,
    p_user_guid        uuid,
    p_redirect_uri     text,
    p_code_challenge   text,
    p_lifetime_seconds integer)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    DELETE FROM authorization_codes
    WHERE authorization_code_id IN (
        SELECT authorization_code_id
        FROM authorization_codes
        WHERE expires_at_utc < v_now - interval '1 hour'
        FOR UPDATE SKIP LOCKED);

    INSERT INTO authorization_codes (code_hash, application_id, user_id, redirect_uri, code_challenge, expires_at_utc)
    SELECT p_code_hash, a.application_id, u.user_id, p_redirect_uri, p_code_challenge,
           v_now + make_interval(secs => p_lifetime_seconds)
    FROM applications a
    CROSS JOIN users u
    WHERE a.client_id = p_client_id
      AND u.user_guid = p_user_guid;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Unknown client or user for authorization code.' USING ERRCODE = 'AS001';
    END IF;
END;
$$;

-- Atomically marks the code as consumed and returns it, only if it was neither consumed nor
-- expired: a code can therefore be exchanged exactly once, even under concurrent requests.
-- Returns no row when the code is unknown, already used or expired.
CREATE OR REPLACE FUNCTION sp_authorization_code_consume(p_code_hash text)
RETURNS TABLE (
    client_id      varchar,
    user_guid      uuid,
    redirect_uri   varchar,
    code_challenge varchar)
LANGUAGE sql AS $$
    UPDATE authorization_codes c
    SET consumed_at_utc = clock_timestamp()
    FROM applications a, users u
    WHERE c.code_hash = p_code_hash
      AND c.consumed_at_utc IS NULL
      AND c.expires_at_utc > clock_timestamp()
      AND a.application_id = c.application_id
      AND u.user_id = c.user_id
    RETURNING a.client_id, u.user_guid, c.redirect_uri, c.code_challenge;
$$;

-- ---------------------------------------------------------------------------------------------
-- Sessions
-- ---------------------------------------------------------------------------------------------

-- Sessions expired or revoked for more than a day are purged on the way.
CREATE OR REPLACE FUNCTION sp_session_create(
    p_token_hash           text,
    p_user_guid            uuid,
    p_is_persistent        boolean,
    p_idle_minutes         integer,
    p_max_lifetime_minutes integer,
    p_user_agent           text,
    p_ip_address           text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_now                 timestamptz := clock_timestamp();
    v_absolute_expires_at timestamptz := v_now + make_interval(mins => p_max_lifetime_minutes);
BEGIN
    DELETE FROM sessions
    WHERE session_id IN (
        SELECT session_id
        FROM sessions
        WHERE expires_at_utc < v_now - interval '1 day'
           OR revoked_at_utc < v_now - interval '1 day'
        FOR UPDATE SKIP LOCKED);

    INSERT INTO sessions (token_hash, user_id, is_persistent, created_at_utc, last_seen_at_utc,
                          expires_at_utc, absolute_expires_at_utc, user_agent, ip_address)
    SELECT p_token_hash, u.user_id, p_is_persistent, v_now, v_now,
           LEAST(v_now + make_interval(mins => p_idle_minutes), v_absolute_expires_at),
           v_absolute_expires_at, p_user_agent, p_ip_address
    FROM users u
    WHERE u.user_guid = p_user_guid;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Unknown user for session.' USING ERRCODE = 'AS002';
    END IF;
END;
$$;

-- Returns the session's user (user_guid, is_admin) when the session is neither revoked nor
-- expired and the user is still active; no row otherwise. Slides the idle expiry, capped by
-- the absolute one, at most once a minute to limit writes.
CREATE OR REPLACE FUNCTION sp_session_validate(p_token_hash text, p_idle_minutes integer)
RETURNS TABLE (user_guid uuid, is_admin boolean)
LANGUAGE plpgsql AS $$
#variable_conflict use_column
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    UPDATE sessions
    SET last_seen_at_utc = v_now,
        expires_at_utc = LEAST(v_now + make_interval(mins => p_idle_minutes), absolute_expires_at_utc)
    WHERE token_hash = p_token_hash
      AND revoked_at_utc IS NULL
      AND expires_at_utc > v_now
      AND last_seen_at_utc < v_now - interval '1 minute';

    RETURN QUERY
    SELECT u.user_guid, u.is_admin
    FROM sessions s
    INNER JOIN users u ON u.user_id = s.user_id
    WHERE s.token_hash = p_token_hash
      AND s.revoked_at_utc IS NULL
      AND s.expires_at_utc > v_now
      AND u.is_active;
END;
$$;

CREATE OR REPLACE FUNCTION sp_session_revoke(p_token_hash text)
RETURNS void LANGUAGE sql AS $$
    UPDATE sessions
    SET revoked_at_utc = clock_timestamp()
    WHERE token_hash = p_token_hash
      AND revoked_at_utc IS NULL;
$$;
