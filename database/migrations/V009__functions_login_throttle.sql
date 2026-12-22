-- Seconds left before the identifier may try again (0 when it is not locked). Rounded up, so that
-- a client honouring Retry-After never comes back a little too early.
CREATE OR REPLACE FUNCTION sp_login_throttle_get_lock(p_throttle_key text)
RETURNS integer LANGUAGE sql STABLE AS $$
    SELECT COALESCE(
        (SELECT GREATEST(ceil(extract(epoch FROM locked_until_utc - clock_timestamp())), 0)::integer
         FROM login_throttle
         WHERE throttle_key = p_throttle_key), 0);
$$;

-- Counts one failure and returns the new count. The count starts again from 1 when the previous
-- failure is older than p_reset_after_minutes. Rows idle for that long are purged on the way.
CREATE OR REPLACE FUNCTION sp_login_throttle_register_failure(p_throttle_key text, p_reset_after_minutes integer)
RETURNS integer LANGUAGE plpgsql AS $$
DECLARE
    v_now          timestamptz := clock_timestamp();
    v_reset_before timestamptz := v_now - make_interval(mins => p_reset_after_minutes);
    v_failed_count integer;
BEGIN
    DELETE FROM login_throttle
    WHERE throttle_key IN (
        SELECT throttle_key
        FROM login_throttle
        WHERE last_failure_at_utc < v_reset_before
          AND (locked_until_utc IS NULL OR locked_until_utc < v_now)
          AND throttle_key <> p_throttle_key
        FOR UPDATE SKIP LOCKED);

    -- Atomic: two concurrent failures on the same key are both counted.
    INSERT INTO login_throttle AS t (throttle_key, failed_count, last_failure_at_utc)
    VALUES (p_throttle_key, 1, v_now)
    ON CONFLICT (throttle_key) DO UPDATE
        SET failed_count = CASE WHEN t.last_failure_at_utc < v_reset_before THEN 1 ELSE t.failed_count + 1 END,
            last_failure_at_utc = v_now
    RETURNING failed_count INTO v_failed_count;

    RETURN v_failed_count;
END;
$$;

-- Locks the identifier for p_lock_seconds from now. Never shortens a lock already in place.
CREATE OR REPLACE FUNCTION sp_login_throttle_lock(p_throttle_key text, p_lock_seconds integer)
RETURNS void LANGUAGE sql AS $$
    -- GREATEST ignores NULLs.
    UPDATE login_throttle
    SET locked_until_utc = GREATEST(locked_until_utc, clock_timestamp() + make_interval(secs => p_lock_seconds))
    WHERE throttle_key = p_throttle_key;
$$;

-- Successful sign-in: the identifier starts again with a clean slate.
CREATE OR REPLACE FUNCTION sp_login_throttle_reset(p_throttle_key text)
RETURNS void LANGUAGE sql AS $$
    DELETE FROM login_throttle WHERE throttle_key = p_throttle_key;
$$;
