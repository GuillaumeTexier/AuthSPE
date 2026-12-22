-- All the tables. The backend never touches them: only the views (vw_*) and functions (sp_*).
-- Hashes are varchar(64), not char(64): comparing a char column to a text parameter would not use
-- its index.

-- ---------------------------------------------------------------------------------------------
-- Applications
-- ---------------------------------------------------------------------------------------------

CREATE TABLE applications
(
    application_id     integer      GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_applications PRIMARY KEY,
    application_guid   uuid         NOT NULL DEFAULT gen_random_uuid(),
    name               varchar(200) NOT NULL,
    url                varchar(500) NOT NULL,
    client_id          varchar(100) NOT NULL,
    client_secret_hash varchar(500) NOT NULL,
    webhook_url        varchar(500) NULL,
    is_active          boolean      NOT NULL DEFAULT true,
    -- May call the user REST API (client_credentials grant) only if an administrator allowed it.
    allow_user_api     boolean      NOT NULL DEFAULT false,
    created_at_utc     timestamptz  NOT NULL DEFAULT clock_timestamp(),
    modified_at_utc    timestamptz  NULL,
    CONSTRAINT uq_applications_application_guid UNIQUE (application_guid),
    CONSTRAINT uq_applications_client_id UNIQUE (client_id)
);

CREATE TABLE application_redirect_uris
(
    application_redirect_uri_id integer      GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_application_redirect_uris PRIMARY KEY,
    application_id              integer      NOT NULL,
    redirect_uri                varchar(500) NOT NULL,
    created_at_utc              timestamptz  NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_application_redirect_uris_applications FOREIGN KEY (application_id)
        REFERENCES applications (application_id) ON DELETE CASCADE,
    CONSTRAINT uq_application_redirect_uris_app_uri UNIQUE (application_id, redirect_uri)
);

-- ---------------------------------------------------------------------------------------------
-- Users
-- ---------------------------------------------------------------------------------------------

CREATE TABLE users
(
    user_id            integer      GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_users PRIMARY KEY,
    user_guid          uuid         NOT NULL DEFAULT gen_random_uuid(),
    last_name          varchar(100) NOT NULL,
    first_name         varchar(100) NOT NULL,
    licence_number     varchar(50)  NULL,
    email              varchar(256) NOT NULL,
    password_hash      varchar(500) NOT NULL,
    password_algorithm varchar(50)  NOT NULL DEFAULT 'AspNetCoreIdentityV3',
    is_active          boolean      NOT NULL DEFAULT true,
    -- The only privilege: who may manage users and applications. No groups or roles.
    is_admin           boolean      NOT NULL DEFAULT false,
    created_at_utc     timestamptz  NOT NULL DEFAULT clock_timestamp(),
    modified_at_utc    timestamptz  NULL,
    CONSTRAINT uq_users_user_guid UNIQUE (user_guid)
);

-- Emails and licence numbers are unique whatever their case. Several users may have no licence
-- number: NULLs are distinct in a unique index.
CREATE UNIQUE INDEX uq_users_email ON users (lower(email));
CREATE UNIQUE INDEX uq_users_licence_number ON users (lower(licence_number));

-- ---------------------------------------------------------------------------------------------
-- OAuth 2.0 authorization codes (Authorization Code + PKCE grant). Only the SHA-256 hash of a
-- code is stored; codes are single-use and short-lived.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE authorization_codes
(
    authorization_code_id bigint       GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_authorization_codes PRIMARY KEY,
    code_hash             varchar(64)  NOT NULL,
    application_id        integer      NOT NULL,
    user_id               integer      NOT NULL,
    redirect_uri          varchar(500) NOT NULL,
    code_challenge        varchar(128) NOT NULL,
    created_at_utc        timestamptz  NOT NULL DEFAULT clock_timestamp(),
    expires_at_utc        timestamptz  NOT NULL,
    consumed_at_utc       timestamptz  NULL,
    CONSTRAINT uq_authorization_codes_code_hash UNIQUE (code_hash),
    CONSTRAINT fk_authorization_codes_applications FOREIGN KEY (application_id)
        REFERENCES applications (application_id) ON DELETE CASCADE,
    CONSTRAINT fk_authorization_codes_users FOREIGN KEY (user_id)
        REFERENCES users (user_id) ON DELETE CASCADE
);

CREATE INDEX ix_authorization_codes_expires_at_utc ON authorization_codes (expires_at_utc);

-- ---------------------------------------------------------------------------------------------
-- Server-side SSO sessions. The browser holds an opaque random token in the
-- __Host-authspe_session cookie; only its SHA-256 hash is stored here, so a database leak does
-- not leak usable sessions. Revocation (logout) takes effect immediately.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE sessions
(
    session_id              bigint       GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_sessions PRIMARY KEY,
    token_hash              varchar(64)  NOT NULL,
    user_id                 integer      NOT NULL,
    is_persistent           boolean      NOT NULL,
    created_at_utc          timestamptz  NOT NULL DEFAULT clock_timestamp(),
    last_seen_at_utc        timestamptz  NOT NULL DEFAULT clock_timestamp(),
    -- Sliding expiry (idle timeout), never later than absolute_expires_at_utc.
    expires_at_utc          timestamptz  NOT NULL,
    absolute_expires_at_utc timestamptz  NOT NULL,
    revoked_at_utc          timestamptz  NULL,
    user_agent              varchar(300) NULL,
    ip_address              varchar(45)  NULL,
    CONSTRAINT uq_sessions_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_sessions_users FOREIGN KEY (user_id)
        REFERENCES users (user_id) ON DELETE CASCADE
);

CREATE INDEX ix_sessions_expires_at_utc ON sessions (expires_at_utc);
CREATE INDEX ix_sessions_user_id ON sessions (user_id);

-- ---------------------------------------------------------------------------------------------
-- Optional multi-factor authentication, as a second factor after the password: TOTP (RFC 6238,
-- secret encrypted by the backend with AES-GCM), WebAuthn credentials (public keys only),
-- single-use recovery codes (SHA-256 of 80-bit codes) and short-lived challenges.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE user_totp
(
    user_id          integer     NOT NULL CONSTRAINT pk_user_totp PRIMARY KEY,
    secret_encrypted bytea       NOT NULL,
    -- NULL while the user has not yet proven, with a first code, that the app is set up.
    confirmed_at_utc timestamptz NULL,
    -- Highest time step already accepted: a code is never accepted twice (replay).
    last_used_step   bigint      NOT NULL DEFAULT 0,
    created_at_utc   timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT fk_user_totp_users FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
);

CREATE TABLE user_webauthn_credentials
(
    webauthn_credential_id integer      GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_user_webauthn_credentials PRIMARY KEY,
    credential_guid        uuid         NOT NULL DEFAULT gen_random_uuid(),
    user_id                integer      NOT NULL,
    credential_id          bytea        NOT NULL CONSTRAINT ck_user_webauthn_credentials_credential_id CHECK (octet_length(credential_id) <= 1023),
    public_key             bytea        NOT NULL,
    sign_count             bigint       NOT NULL,
    aa_guid                uuid         NULL,
    name                   varchar(100) NOT NULL,
    created_at_utc         timestamptz  NOT NULL DEFAULT clock_timestamp(),
    last_used_at_utc       timestamptz  NULL,
    CONSTRAINT uq_user_webauthn_credentials_credential_guid UNIQUE (credential_guid),
    CONSTRAINT uq_user_webauthn_credentials_credential_id UNIQUE (credential_id),
    CONSTRAINT fk_user_webauthn_credentials_users FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
);

CREATE INDEX ix_user_webauthn_credentials_user_id ON user_webauthn_credentials (user_id);

CREATE TABLE user_recovery_codes
(
    user_recovery_code_id integer     GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_user_recovery_codes PRIMARY KEY,
    user_id               integer     NOT NULL,
    code_hash             varchar(64) NOT NULL,
    used_at_utc           timestamptz NULL,
    CONSTRAINT fk_user_recovery_codes_users FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
);

CREATE INDEX ix_user_recovery_codes_user_id ON user_recovery_codes (user_id);

CREATE TABLE mfa_challenges
(
    mfa_challenge_id bigint      GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_mfa_challenges PRIMARY KEY,
    -- 'login': password checked, second factor pending (token_hash = hash of the MFA cookie).
    -- 'webauthn-register': WebAuthn creation options awaiting the browser's answer (one per user).
    purpose          varchar(20) NOT NULL,
    token_hash       varchar(64) NULL,
    user_id          integer     NOT NULL,
    is_persistent    boolean     NOT NULL DEFAULT false,
    options_json     text        NULL,
    failed_attempts  integer     NOT NULL DEFAULT 0,
    created_at_utc   timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at_utc   timestamptz NOT NULL,
    CONSTRAINT ck_mfa_challenges_purpose CHECK (purpose IN ('login', 'webauthn-register')),
    CONSTRAINT uq_mfa_challenges_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_mfa_challenges_users FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
);

CREATE INDEX ix_mfa_challenges_user_id ON mfa_challenges (user_id);
CREATE INDEX ix_mfa_challenges_expires_at_utc ON mfa_challenges (expires_at_utc);

-- ---------------------------------------------------------------------------------------------
-- Per-account protection against password (and second factor) guessing spread over many IP
-- addresses. Failures are counted per login identifier, whether or not an account exists, so that
-- being locked reveals nothing about which emails are registered. The key is the SHA-256 of the
-- normalized email (computed by the API): the email itself is not stored here.
-- Locks are always temporary: a permanent lock would let anyone lock a member out at will.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE login_throttle
(
    throttle_key        varchar(64) NOT NULL CONSTRAINT pk_login_throttle PRIMARY KEY,
    failed_count        integer     NOT NULL,
    last_failure_at_utc timestamptz NOT NULL,
    locked_until_utc    timestamptz NULL
);

CREATE INDEX ix_login_throttle_last_failure_at_utc ON login_throttle (last_failure_at_utc);

-- ---------------------------------------------------------------------------------------------
-- User-modification webhook. When a user is created or changed, every active application with a
-- webhook URL is notified. The notification is minimal (event type and user GUID): the application
-- reads the user through the API if it needs the details, so no personal data travels in webhooks.
-- Notifications are queued here in the same transaction as the change (nothing is lost if the
-- application, or AuthSPE, is down), then sent and retried by the API's background dispatcher.
-- ---------------------------------------------------------------------------------------------

CREATE TABLE webhook_deliveries
(
    webhook_delivery_id bigint       GENERATED ALWAYS AS IDENTITY CONSTRAINT pk_webhook_deliveries PRIMARY KEY,
    -- "jti" of the signed notification: lets the application ignore a notification sent twice.
    event_guid          uuid         NOT NULL DEFAULT gen_random_uuid(),
    application_id      integer      NOT NULL,
    event_type          varchar(40)  NOT NULL,
    user_guid           uuid         NULL,
    created_at_utc      timestamptz  NOT NULL DEFAULT clock_timestamp(),
    attempt_count       integer      NOT NULL DEFAULT 0,
    -- NULL once delivered or abandoned. While a dispatcher holds the row, its lease end.
    next_attempt_at_utc timestamptz  NULL,
    last_attempt_at_utc timestamptz  NULL,
    last_status_code    integer      NULL,
    last_error          varchar(400) NULL,
    delivered_at_utc    timestamptz  NULL,
    abandoned_at_utc    timestamptz  NULL,
    CONSTRAINT uq_webhook_deliveries_event_guid UNIQUE (event_guid),
    CONSTRAINT ck_webhook_deliveries_event_type CHECK (event_type IN ('user-created', 'user-updated', 'test')),
    CONSTRAINT fk_webhook_deliveries_applications FOREIGN KEY (application_id)
        REFERENCES applications (application_id) ON DELETE CASCADE
);

CREATE INDEX ix_webhook_deliveries_due ON webhook_deliveries (next_attempt_at_utc)
    WHERE next_attempt_at_utc IS NOT NULL;
CREATE INDEX ix_webhook_deliveries_application ON webhook_deliveries (application_id, created_at_utc);
