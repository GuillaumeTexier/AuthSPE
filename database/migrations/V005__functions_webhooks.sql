-- Queues one notification per active application that has a webhook URL. Called by the user
-- functions, inside their transaction.
CREATE OR REPLACE FUNCTION sp_webhook_enqueue_user_event(p_user_guid uuid, p_event_type text)
RETURNS void LANGUAGE sql AS $$
    INSERT INTO webhook_deliveries (application_id, event_type, user_guid, next_attempt_at_utc)
    SELECT a.application_id, p_event_type, p_user_guid, clock_timestamp()
    FROM applications a
    WHERE a.is_active
      AND btrim(a.webhook_url) <> '';
$$;

-- Test notification from the Applications page. True when queued, false when the application is
-- unknown, inactive or has no webhook URL.
CREATE OR REPLACE FUNCTION sp_webhook_delivery_enqueue_test(p_application_guid uuid)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO webhook_deliveries (application_id, event_type, user_guid, next_attempt_at_utc)
    SELECT a.application_id, 'test', NULL, clock_timestamp()
    FROM applications a
    WHERE a.application_guid = p_application_guid
      AND a.is_active
      AND btrim(a.webhook_url) <> '';

    RETURN FOUND;
END;
$$;

-- Takes up to p_batch_size due notifications for this dispatcher: their next attempt is pushed back
-- by p_lease_seconds, so that another instance does not send them at the same time (SKIP LOCKED
-- skips rows already taken). Finished notifications older than 30 days are purged on the way.
CREATE OR REPLACE FUNCTION sp_webhook_delivery_claim_due(p_batch_size integer, p_lease_seconds integer)
RETURNS TABLE (
    webhook_delivery_id   bigint,
    event_guid            uuid,
    event_type            varchar,
    user_guid             uuid,
    attempt_count         integer,
    client_id             varchar,
    webhook_url           varchar,
    application_is_active boolean)
LANGUAGE plpgsql AS $$
#variable_conflict use_column
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    DELETE FROM webhook_deliveries
    WHERE webhook_delivery_id IN (
        SELECT old.webhook_delivery_id
        FROM webhook_deliveries old
        WHERE old.next_attempt_at_utc IS NULL
          AND COALESCE(old.delivered_at_utc, old.abandoned_at_utc) < v_now - interval '30 days'
        FOR UPDATE SKIP LOCKED);

    RETURN QUERY
    WITH due AS MATERIALIZED
    (
        SELECT d.webhook_delivery_id
        FROM webhook_deliveries d
        WHERE d.next_attempt_at_utc <= v_now
        ORDER BY d.next_attempt_at_utc
        LIMIT p_batch_size
        FOR UPDATE SKIP LOCKED
    )
    UPDATE webhook_deliveries d
    SET next_attempt_at_utc = v_now + make_interval(secs => p_lease_seconds)
    FROM due, applications a
    WHERE d.webhook_delivery_id = due.webhook_delivery_id
      AND a.application_id = d.application_id
    RETURNING d.webhook_delivery_id, d.event_guid, d.event_type, d.user_guid, d.attempt_count,
              a.client_id, a.webhook_url, a.is_active;
END;
$$;

-- Records one attempt. Success: delivered. Failure: next attempt in p_retry_after_seconds, or
-- abandoned when it is NULL (no attempt left, or the application no longer takes webhooks).
CREATE OR REPLACE FUNCTION sp_webhook_delivery_record_attempt(
    p_webhook_delivery_id bigint,
    p_succeeded           boolean,
    p_status_code         integer,
    p_error               text,
    p_retry_after_seconds integer)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    v_now timestamptz := clock_timestamp();
BEGIN
    UPDATE webhook_deliveries
    SET attempt_count = attempt_count + 1,
        last_attempt_at_utc = v_now,
        last_status_code = p_status_code,
        last_error = CASE WHEN p_succeeded THEN NULL ELSE p_error END,
        delivered_at_utc = CASE WHEN p_succeeded THEN v_now END,
        abandoned_at_utc = CASE WHEN NOT p_succeeded AND p_retry_after_seconds IS NULL THEN v_now END,
        -- NULL when there is no retry delay.
        next_attempt_at_utc = CASE WHEN NOT p_succeeded THEN v_now + make_interval(secs => p_retry_after_seconds) END
    WHERE webhook_delivery_id = p_webhook_delivery_id;
END;
$$;

-- Recent notifications of one application, for the administrators.
CREATE OR REPLACE FUNCTION sp_webhook_delivery_list_by_application(p_application_guid uuid, p_top integer)
RETURNS TABLE (
    event_guid          uuid,
    event_type          varchar,
    user_guid           uuid,
    created_at_utc      timestamptz,
    attempt_count       integer,
    next_attempt_at_utc timestamptz,
    last_attempt_at_utc timestamptz,
    last_status_code    integer,
    last_error          varchar,
    delivered_at_utc    timestamptz,
    abandoned_at_utc    timestamptz)
LANGUAGE sql STABLE AS $$
    SELECT d.event_guid, d.event_type, d.user_guid, d.created_at_utc, d.attempt_count,
           d.next_attempt_at_utc, d.last_attempt_at_utc, d.last_status_code, d.last_error,
           d.delivered_at_utc, d.abandoned_at_utc
    FROM webhook_deliveries d
    INNER JOIN applications a ON a.application_id = d.application_id
    WHERE a.application_guid = p_application_guid
    ORDER BY d.webhook_delivery_id DESC
    LIMIT p_top;
$$;
