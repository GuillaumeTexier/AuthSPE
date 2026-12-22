-- ---------------------------------------------------------------------------------------------
-- Status
-- ---------------------------------------------------------------------------------------------

-- One row (no row for an unknown user): which second factors the user can use.
CREATE OR REPLACE FUNCTION sp_user_mfa_get_status(p_user_guid uuid)
RETURNS TABLE (
    totp_enabled              boolean,
    webauthn_credential_count integer,
    recovery_codes_remaining  integer)
LANGUAGE sql STABLE AS $$
    SELECT
        EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = u.user_id AND t.confirmed_at_utc IS NOT NULL),
        (SELECT count(*)::integer FROM user_webauthn_credentials c WHERE c.user_id = u.user_id),
        (SELECT count(*)::integer FROM user_recovery_codes r WHERE r.user_id = u.user_id AND r.used_at_utc IS NULL)
    FROM users u
    WHERE u.user_guid = p_user_guid;
$$;

-- Administrator reset (lost device): removes every second factor and pending challenge.
CREATE OR REPLACE FUNCTION sp_user_mfa_reset(p_user_guid uuid)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    -- The user row is locked, as in every function replacing the user's factors: they run in turn.
    v_user_id integer := (SELECT user_id FROM users WHERE user_guid = p_user_guid FOR UPDATE);
BEGIN
    DELETE FROM user_totp WHERE user_id = v_user_id;
    DELETE FROM user_webauthn_credentials WHERE user_id = v_user_id;
    DELETE FROM user_recovery_codes WHERE user_id = v_user_id;
    DELETE FROM mfa_challenges WHERE user_id = v_user_id;
END;
$$;

-- ---------------------------------------------------------------------------------------------
-- TOTP
-- ---------------------------------------------------------------------------------------------

-- Stores a new, unconfirmed secret (replacing any previous unconfirmed one). Refused when a
-- confirmed TOTP already exists: it must be removed first. The API relies on the AS011 code.
CREATE OR REPLACE FUNCTION sp_user_totp_set_pending(p_user_guid uuid, p_secret_encrypted bytea)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_user_id integer := (SELECT user_id FROM users WHERE user_guid = p_user_guid FOR UPDATE);
BEGIN
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Unknown user.' USING ERRCODE = 'AS010';
    END IF;

    -- The condition also covers a confirmation arriving at the same time.
    INSERT INTO user_totp AS t (user_id, secret_encrypted)
    VALUES (v_user_id, p_secret_encrypted)
    ON CONFLICT (user_id) DO UPDATE
        SET secret_encrypted = excluded.secret_encrypted,
            last_used_step = 0,
            created_at_utc = excluded.created_at_utc
        WHERE t.confirmed_at_utc IS NULL;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'TOTP already enabled.' USING ERRCODE = 'AS011';
    END IF;
END;
$$;

-- Internal use only: the encrypted secret, never exposed by a view.
CREATE OR REPLACE FUNCTION sp_user_totp_get_for_auth(p_user_guid uuid)
RETURNS TABLE (secret_encrypted bytea, is_confirmed boolean, last_used_step bigint)
LANGUAGE sql STABLE AS $$
    SELECT t.secret_encrypted, t.confirmed_at_utc IS NOT NULL, t.last_used_step
    FROM user_totp t
    INNER JOIN users u ON u.user_id = t.user_id
    WHERE u.user_guid = p_user_guid;
$$;

-- Confirms the pending secret with its first valid code. False when there is none pending.
CREATE OR REPLACE FUNCTION sp_user_totp_confirm(p_user_guid uuid, p_step bigint)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    UPDATE user_totp t
    SET confirmed_at_utc = clock_timestamp(),
        last_used_step = p_step
    FROM users u
    WHERE u.user_id = t.user_id
      AND u.user_guid = p_user_guid
      AND t.confirmed_at_utc IS NULL;

    RETURN FOUND;
END;
$$;

-- Atomically records the time step of an accepted code, only if it is newer than the last one:
-- the same code (or an older one) can never be used twice. False when it is refused.
CREATE OR REPLACE FUNCTION sp_user_totp_use_step(p_user_guid uuid, p_step bigint)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    UPDATE user_totp t
    SET last_used_step = p_step
    FROM users u
    WHERE u.user_id = t.user_id
      AND u.user_guid = p_user_guid
      AND t.confirmed_at_utc IS NOT NULL
      AND t.last_used_step < p_step;

    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION sp_user_totp_delete(p_user_guid uuid)
RETURNS void LANGUAGE sql AS $$
    DELETE FROM user_totp t
    USING users u
    WHERE u.user_id = t.user_id
      AND u.user_guid = p_user_guid;
$$;

-- ---------------------------------------------------------------------------------------------
-- WebAuthn
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION sp_webauthn_credential_create(
    p_user_guid     uuid,
    p_credential_id bytea,
    p_public_key    bytea,
    p_sign_count    bigint,
    p_aa_guid       uuid,
    p_name          text)
RETURNS uuid LANGUAGE plpgsql AS $$
DECLARE
    v_credential_guid uuid;
BEGIN
    INSERT INTO user_webauthn_credentials (user_id, credential_id, public_key, sign_count, aa_guid, name)
    SELECT u.user_id, p_credential_id, p_public_key, p_sign_count, p_aa_guid, p_name
    FROM users u
    WHERE u.user_guid = p_user_guid
    RETURNING credential_guid INTO v_credential_guid;

    IF v_credential_guid IS NULL THEN
        RAISE EXCEPTION 'Unknown user for WebAuthn credential.' USING ERRCODE = 'AS012';
    END IF;

    RETURN v_credential_guid;
END;
$$;

-- The user's credentials, without public keys: for the account page and for allow/exclude lists.
CREATE OR REPLACE FUNCTION sp_webauthn_credential_list_by_user(p_user_guid uuid)
RETURNS TABLE (
    credential_guid  uuid,
    credential_id    bytea,
    name             varchar,
    created_at_utc   timestamptz,
    last_used_at_utc timestamptz)
LANGUAGE sql STABLE AS $$
    SELECT c.credential_guid, c.credential_id, c.name, c.created_at_utc, c.last_used_at_utc
    FROM user_webauthn_credentials c
    INNER JOIN users u ON u.user_id = c.user_id
    WHERE u.user_guid = p_user_guid
    ORDER BY c.created_at_utc;
$$;

-- Internal use only (assertion check): the public key and signature counter.
CREATE OR REPLACE FUNCTION sp_webauthn_credential_get_by_credential_id(p_credential_id bytea)
RETURNS TABLE (user_guid uuid, credential_guid uuid, public_key bytea, sign_count bigint)
LANGUAGE sql STABLE AS $$
    SELECT u.user_guid, c.credential_guid, c.public_key, c.sign_count
    FROM user_webauthn_credentials c
    INNER JOIN users u ON u.user_id = c.user_id
    WHERE c.credential_id = p_credential_id;
$$;

CREATE OR REPLACE FUNCTION sp_webauthn_credential_record_use(p_credential_id bytea, p_sign_count bigint)
RETURNS void LANGUAGE sql AS $$
    UPDATE user_webauthn_credentials
    SET sign_count = p_sign_count,
        last_used_at_utc = clock_timestamp()
    WHERE credential_id = p_credential_id;
$$;

-- False: unknown credential or credential of another user.
CREATE OR REPLACE FUNCTION sp_webauthn_credential_delete(p_user_guid uuid, p_credential_guid uuid)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM user_webauthn_credentials c
    USING users u
    WHERE u.user_id = c.user_id
      AND u.user_guid = p_user_guid
      AND c.credential_guid = p_credential_guid;

    RETURN FOUND;
END;
$$;

-- ---------------------------------------------------------------------------------------------
-- Recovery codes
-- ---------------------------------------------------------------------------------------------

-- Replaces all the user's codes (an empty list just removes them).
CREATE OR REPLACE FUNCTION sp_recovery_codes_replace(p_user_guid uuid, p_code_hashes text[])
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_user_id integer := (SELECT user_id FROM users WHERE user_guid = p_user_guid FOR UPDATE);
BEGIN
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Unknown user.' USING ERRCODE = 'AS013';
    END IF;

    DELETE FROM user_recovery_codes WHERE user_id = v_user_id;
    INSERT INTO user_recovery_codes (user_id, code_hash)
    SELECT v_user_id, code_hash FROM unnest(p_code_hashes) AS code_hash;
END;
$$;

-- Atomically burns one unused code. False when there is no such unused code.
CREATE OR REPLACE FUNCTION sp_recovery_code_use(p_user_guid uuid, p_code_hash text)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    UPDATE user_recovery_codes r
    SET used_at_utc = clock_timestamp()
    FROM users u
    WHERE u.user_id = r.user_id
      AND u.user_guid = p_user_guid
      AND r.code_hash = p_code_hash
      AND r.used_at_utc IS NULL;

    RETURN FOUND;
END;
$$;

-- ---------------------------------------------------------------------------------------------
-- Challenges
-- ---------------------------------------------------------------------------------------------

-- Pending login: the password was right, the second factor is awaited. Expired challenges are
-- purged on the way.
CREATE OR REPLACE FUNCTION sp_mfa_challenge_create_login(
    p_token_hash       text,
    p_user_guid        uuid,
    p_is_persistent    boolean,
    p_lifetime_seconds integer)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    DELETE FROM mfa_challenges
    WHERE mfa_challenge_id IN (
        SELECT mfa_challenge_id FROM mfa_challenges WHERE expires_at_utc < v_now FOR UPDATE SKIP LOCKED);

    INSERT INTO mfa_challenges (purpose, token_hash, user_id, is_persistent, expires_at_utc)
    SELECT 'login', p_token_hash, u.user_id, p_is_persistent, v_now + make_interval(secs => p_lifetime_seconds)
    FROM users u
    WHERE u.user_guid = p_user_guid;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Unknown user for MFA challenge.' USING ERRCODE = 'AS014';
    END IF;
END;
$$;

-- The pending login, if still valid: not expired, fewer than p_max_attempts failures, user active.
-- The email is returned because second-factor failures count against the same per-account lock as
-- password failures.
CREATE OR REPLACE FUNCTION sp_mfa_challenge_get_login(p_token_hash text, p_max_attempts integer)
RETURNS TABLE (user_guid uuid, email varchar, is_persistent boolean, options_json text)
LANGUAGE sql STABLE AS $$
    SELECT u.user_guid, u.email, c.is_persistent, c.options_json
    FROM mfa_challenges c
    INNER JOIN users u ON u.user_id = c.user_id
    WHERE c.token_hash = p_token_hash
      AND c.purpose = 'login'
      AND c.expires_at_utc > clock_timestamp()
      AND c.failed_attempts < p_max_attempts
      AND u.is_active;
$$;

-- Stores the WebAuthn assertion options issued for a pending login.
CREATE OR REPLACE FUNCTION sp_mfa_challenge_set_options(p_token_hash text, p_options_json text)
RETURNS void LANGUAGE sql AS $$
    UPDATE mfa_challenges
    SET options_json = p_options_json
    WHERE token_hash = p_token_hash
      AND purpose = 'login';
$$;

CREATE OR REPLACE FUNCTION sp_mfa_challenge_register_failure(p_token_hash text)
RETURNS void LANGUAGE sql AS $$
    UPDATE mfa_challenges
    SET failed_attempts = failed_attempts + 1
    WHERE token_hash = p_token_hash;
$$;

-- Removes the pending login. False when it is gone, so that two concurrent successful
-- verifications cannot both open a session.
CREATE OR REPLACE FUNCTION sp_mfa_challenge_consume(p_token_hash text)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM mfa_challenges
    WHERE token_hash = p_token_hash
      AND purpose = 'login'
      AND expires_at_utc > clock_timestamp();

    RETURN FOUND;
END;
$$;

-- Pending WebAuthn registration: one per user, replacing any previous one.
CREATE OR REPLACE FUNCTION sp_mfa_challenge_set_registration(
    p_user_guid        uuid,
    p_options_json     text,
    p_lifetime_seconds integer)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_user_id integer := (SELECT user_id FROM users WHERE user_guid = p_user_guid FOR UPDATE);
    v_now     timestamptz := clock_timestamp();
BEGIN
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'Unknown user.' USING ERRCODE = 'AS015';
    END IF;

    DELETE FROM mfa_challenges
    WHERE mfa_challenge_id IN (
        SELECT mfa_challenge_id FROM mfa_challenges WHERE expires_at_utc < v_now FOR UPDATE SKIP LOCKED);

    DELETE FROM mfa_challenges WHERE user_id = v_user_id AND purpose = 'webauthn-register';

    INSERT INTO mfa_challenges (purpose, user_id, options_json, expires_at_utc)
    VALUES ('webauthn-register', v_user_id, p_options_json, v_now + make_interval(secs => p_lifetime_seconds));
END;
$$;

-- Takes (reads and removes) the pending registration: its options can only be used once.
-- NULL when there is none or it has expired.
CREATE OR REPLACE FUNCTION sp_mfa_challenge_take_registration(p_user_guid uuid)
RETURNS text LANGUAGE sql AS $$
    WITH taken AS
    (
        DELETE FROM mfa_challenges c
        USING users u
        WHERE u.user_id = c.user_id
          AND u.user_guid = p_user_guid
          AND c.purpose = 'webauthn-register'
        RETURNING c.options_json, c.expires_at_utc
    )
    SELECT options_json FROM taken WHERE expires_at_utc > clock_timestamp();
$$;
