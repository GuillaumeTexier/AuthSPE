# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project overview

AuthSPE is a centralized user-management and authentication tool for Stade Poitevin Escrime (a fencing club), acting as the OAuth 2.0 identity provider for the club's other applications. See `projet.md` for the original (French) spec and `README.md` for setup and progress by phase.

Scope from the spec: application management (name, url, client_id, client_secret, redirect URIs, user-modification webhook, guid), user management (nom, prenom, licence, login, email, hashed password, guid), OAuth 2.0 with JWT, SSO via cookies, REST API to search/create/modify users, login page, DDoS protection, optional MFA (TOTP, WebAuthn). **No groups or roles** — the only privilege is the `users.is_admin` flag.

Status: Phases 1 (CRUD foundation), 2 (OAuth 2.0 + JWT), 3 (server-side SSO sessions, app-initiated logout) 4 (optional MFA: TOTP, WebAuthn, recovery codes) and 5 (rate limits, per-account lockout, security headers) are done, as are the user-modification webhook and the "forgotten password" flow and customizable logins; back-channel logout and "revoke all sessions" were left out of Phase 3.

## Commands

```bash
dotnet build backend/AuthSPE.slnx
dotnet test backend/AuthSPE.slnx                       # xUnit, no database needed
cd backend/src/AuthSPE.Api && dotnet run --launch-profile https   # https://localhost:7214, serves /frontend
cd backend/src/AuthSPE.Api && dotnet run -- create-admin --email ... --first-name ... --last-name ...
cd frontend && npm run build:css                        # Tailwind only, no JS bundler
./database/deploy-database.sh                           # needs AUTHSPE_DB_* env vars, psql
docker compose up -d --build                            # migrations + API on :8090 against the existing PostgreSQL, reads .env
docker compose run --rm authspe create-admin --email ... --first-name ... --last-name ...
```

Docker: `.env` (gitignored, template `.env.example`) feeds `docker-compose.yml`; the JWT key `secrets/signing-key.pem` and the MFA key `secrets/mfa-encryption.key` (both gitignored) are mounted read-only. Compose uses the host's existing `postgres` container (`host.docker.internal:5432`), with a dedicated `authspe` database and non-superuser account created once by hand (`database/README.md`).

## Architecture

- **Database** (`database/migrations/VNNN__*.sql`): PostgreSQL 19, snake_case names. The backend never touches tables: only views (`vw_*`) and functions (`sp_*`, parameters `p_*`). Views never expose `password_hash` / `client_secret_hash`; only the dedicated `*_for_auth` / `get_secret_hash*` functions do. Never edit an applied migration — add a new one (`CREATE OR REPLACE`; a view can only gain columns at the end, and a function whose return type changes must be dropped first). Licence numbers are unique on `lower(...)`; logins are unique and stored in lower case; emails are **not** unique. Business errors use SQLSTATE `AS0xx`. The former SQL Server data is imported by the one-shot tool `database/import-from-sqlserver` (outside the solution).
- **Backend** (`backend/src/AuthSPE.Api`, .NET 10, `Npgsql`, no ORM): Controllers → Services → Repositories (one method per database function, called through `DbFunctionExtensions` with `DbParam` parameters, which cut texts to the column length). Secrets (connection string, signing key) never go in `appsettings*.json`: user-secrets / env vars / PEM file.
- **Login** (`Auth/LoginName.cs`, migration V011): users sign in with `users.login`, never their email, which a parent and children may share. The default `prenom.nom` (numbered if taken) is computed in the database only (`fn_login_available`, called by an insert trigger when `login` is null). Always `LoginName.Normalize` + `Check` before a lookup. Malformed or taken: `LoginNameException` (400/409). Changed by administrators, the user API (optional field) or `PUT /api/account/login` (password required). Client applications must identify users by `sub` only.
- **Auth** (`Auth/`): hand-written OAuth server, JWT RS256 via `JsonWebTokenHandler`, key in a PEM file (`SigningKeyProvider`, kid = RFC 7638 thumbprint). Three schemes, each yielding a single `token_use`:
  - `Session` — AuthSPE's own SSO session (not a JWT): opaque random token (`OpaqueToken`) in the `__Host-authspe_session` HttpOnly cookie, SHA-256 hash in `sessions`. `SessionManager` opens/revokes it; `SessionAuthenticationHandler` checks it via `sp_session_validate` on every request (sliding idle expiry, user active, `IsAdmin`). Lifetimes in the `Session` config section. `GET /oauth/logout` closes it and redirects only to the app's `Url` or a declared redirect URI (`PostLogoutRedirectValidator`).
  - `ClientBearer` — `client_credentials` tokens (`aud=authspe-api`), app must be active with `AllowUserApi`.
  - `UserAccess` — user tokens issued to apps (`aud=client_id`), only for `/oauth/userinfo`.
  Authorization codes are stored hashed (SHA-256), single-use, 60 s, PKCE S256 mandatory, exact redirect_uri match.
- **MFA** (`Auth/Mfa/`, `Services/MfaService.cs`, migration V008): optional second factor after the password. If `sp_user_mfa_get_status` says enabled, login opens no session but a pending login (`__Host-authspe_mfa` cookie, hashed in `mfa_challenges`, 5 min, 5 attempts); `/api/auth/mfa/*` opens the session. TOTP and Base32 are hand-written (`Totp`, `Base32`); secrets AES-GCM-encrypted by `MfaSecretProtector` with a key file (`Mfa:EncryptionKeyPath`, never in appsettings); replay blocked by `sp_user_totp_use_step`. WebAuthn via Fido2NetLib (`IFido2`, RP = host of `Jwt:Issuer`), options JSON kept in `mfa_challenges`. Recovery codes: 80-bit, SHA-256. Self-service in `AccountController` (`/api/account/mfa`, password required to remove a factor); admin reset `POST /api/users/{guid}/mfa/reset`.
- **Protection** (`Auth/Protection/`, `Services/LoginProtectionService.cs`, migration V009):
  - Per-IP sliding-window limits: global limiter on every request, static files included (`UseAuthSpeProtection` runs before `UseStaticFiles`), plus `auth` and `mfa` policies. Values are in the `Protection` section.
  - Client IP comes from `X-Forwarded-For` only when `ReverseProxy:KnownNetworks/KnownProxies` is set. It is parsed strictly: a short IPv4 is refused.
  - Per-account lockout in `login_throttle`, keyed by the SHA-256 of the normalized login, whether or not the account exists. Password and second-factor failures count; delays are 1/5/15 min, never permanent. `VerifyCredentialsAsync` returns `CredentialCheck` (Success/Invalid/Locked) and never checks the password while locked.
  - `IPasswordHasher.VerifyAsync` runs through `PasswordHashGate` (bounded concurrency; `ServerBusyException` → 503). It checks a dummy hash for unknown accounts or clients, so timing is constant.
  - Kestrel limits are in `Kestrel:Limits`, bound explicitly. Security headers and CSP are set in `ProtectionApplicationBuilderExtensions`; the CSP needs `'unsafe-eval'` for Vue in-DOM templates, so pages must have no inline script or style.
- **Webhooks** (`Webhooks/`, migration V005):
  - `sp_user_create/update/delete` queue one row per active application with a `webhook_url` in `webhook_deliveries`, inside their transaction. `sp_user_update` does so only on a real change (case-sensitive comparison). Password, admin and MFA changes send nothing.
  - `WebhookDispatcher` (hosted service, woken by `WebhookSignal` after user writes, otherwise polls) leases due rows with `sp_webhook_delivery_claim_due` (FOR UPDATE SKIP LOCKED). It POSTs a Security Event Token: `TokenService.CreateSecurityEventToken`, typ `secevent+jwt`, aud = client_id, `token_use=webhook`, jti = event_guid, events = {urn:authspe:event:<type>: {user_guid}}. Minimal content, no personal data.
  - Delivery uses the `webhooks` HttpClient with no redirects. Any 2xx is delivered; other answers are retried per `Webhooks:RetryDelaysSeconds`, then abandoned.
- **Forgotten password** (`Auth/PasswordReset/`, `Services/PasswordResetService.cs`, `Mail/`, migration V010):
  - `POST /api/auth/password/forgot` takes a login or an email (one message with one link per account sharing it) and only queues it (`PasswordResetQueue`, in memory: a usable link is never stored); `PasswordResetWorker` looks up the account and sends. The answer and its timing never depend on the account. Never log a login, an address or a link.
  - Links are `OpaqueToken`s in the URL fragment, hashed in `password_resets`, 30 min, 3 per account and hour. `sp_password_reset_complete` atomically sets the password, cancels the other links and closes sessions, pending MFA logins and authorization codes. No session is opened; MFA stays required, and the login lock is lifted only without MFA.
  - `POST /api/users/{guid}/password/reset-link` (administrators) sends the same link. `PasswordPolicy` (12 to 128 characters) applies to the reset and to `create-admin`.
  - Email goes through MailKit (`IMailSender`, section `Mail`; empty `Host` = disabled, 503). In Development it targets a local test server on `localhost:1025`.
- **API reference** (`OpenApi/`): native `Microsoft.AspNetCore.OpenApi` document (`/openapi/v1.json`) rendered by Scalar (`/scalar`), mapped in Development or when `ApiDocs:Enabled` is true.
  - The public text is French: `[EndpointSummary]`, `[EndpointDescription]`, `[Tags(ApiTags.X)]` on actions, `[property: Description]` on DTOs. `///` comments stay English developer notes.
  - `AuthSpeOperationTransformer` derives security requirements and 401/403/429 from the `[Authorize]` policies, and documents the hand-read `/oauth/token` form. `AuthSpeDocumentTransformer` holds the introduction, security schemes and the webhook (OpenAPI 3.1 `webhooks`).
  - `OAuthController` / `WellKnownController` have no `[ApiController]`, so they need `[ApiExplorerSettings(IgnoreApi = false)]` to be listed.
  - The Scalar page gets its own CSP through its per-request nonce (`ApiReferenceExtensions.ContentSecurityPolicyFor`); Scalar's telemetry, AI agent and promotional developer toolbar are disabled.
- **Frontend** (`frontend/`): static HTML pages each mounting a small Vue 3 app (vendored `js/vendor/vue.global.prod.js`), `js/api-client.js` wraps fetch (401 → login page with `returnUrl`). Tailwind CLI generates `css/tailwind.css`. Style inspired by www.stadepoitevin-escrime.fr.
