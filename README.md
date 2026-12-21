# AuthSPE

Outil centralisé de gestion des utilisateurs et d'authentification (identity provider) pour les applications du Stade Poitevin Escrime. Voir `projet.md` pour le cahier des charges d'origine et `CLAUDE.md` pour le contexte destiné aux assistants IA.

## Structure

- `database/` — schéma SQL Server (tables, vues, procédures stockées) et script de déploiement des migrations
- `backend/` — API .NET Core 10 (sert aussi le frontend) ; tests unitaires dans `backend/tests/`
- `frontend/` — pages HTML/Vue.js (sans bundler) + Tailwind CSS

## Démarrage avec Docker

`docker-compose.yml` utilise le SQL Server existant (`AUTHSPE_DB_SERVER`, par défaut le conteneur `sqlserver2025` de l'hôte, vu des conteneurs comme `host.docker.internal,1434`) et lance deux services : `db-migrate` (crée la base si besoin et applique les migrations, puis s'arrête) et `authspe` (l'API, qui sert aussi le frontend, image construite par le `Dockerfile`).

1. Copier `.env.example` en `.env` et le remplir (serveur, compte et mot de passe SQL, URL publique `AUTHSPE_ISSUER`, ports). `.env` n'est jamais commité.
2. Générer la clé de signature des jetons et la clé de chiffrement MFA (une seule fois, jamais commitées, à sauvegarder) :
   ```bash
   mkdir -p secrets && openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out secrets/signing-key.pem
   openssl rand -out secrets/mfa-encryption.key 32
   ```
3. `docker compose up -d --build`, puis ouvrir http://localhost:8090 (port `AUTHSPE_HTTP_PORT`).
4. Premier administrateur (le mot de passe est demandé à la saisie) :
   ```bash
   docker compose run --rm authspe create-admin --email admin@exemple.fr --first-name Prénom --last-name Nom
   ```

Sur `sqlserver2025`, la base `AuthSPE` a ses fichiers dans `/var/opt/mssql/authspe`, à l'intérieur du conteneur : le dossier de données monté depuis Windows ne permet pas de créer de base (erreur système 31). Elle survit à un redémarrage du conteneur, pas à sa recréation. En production, placer AuthSPE derrière un reverse proxy HTTPS et mettre l'URL `https://` publique dans `AUTHSPE_ISSUER`.

## Démarrage rapide (dev local, sans Docker)

1. Déployer la base de données : voir `database/README.md`
2. Configurer la chaîne de connexion du backend : `dotnet user-secrets set "ConnectionStrings:AuthSPE" "..."` dans `backend/src/AuthSPE.Api`
3. Générer le CSS frontend : `cd frontend && npm install && npm run build:css`
4. Créer le premier administrateur (l'API étant protégée, c'est le seul moyen) :
   ```bash
   cd backend/src/AuthSPE.Api
   dotnet run -- create-admin --email admin@exemple.fr --first-name Prénom --last-name Nom
   ```
   Le mot de passe (12 caractères minimum) est demandé sur l'entrée standard, ou lu dans la variable `AUTHSPE_ADMIN_PASSWORD`. Si le compte existe déjà, il reçoit seulement les droits d'administrateur.
5. Lancer l'API en HTTPS (le cookie de session `__Host-` et l'issuer l'exigent) : `dotnet run --launch-profile https`, puis ouvrir https://localhost:7214
6. Tests : `dotnet test backend/AuthSPE.slnx`

## OAuth 2.0 / JWT (Phase 2)

| Point d'entrée | Rôle |
|---|---|
| `GET /oauth/authorize` | Authorization Code + PKCE S256 obligatoire ; redirige vers la page de connexion si besoin |
| `POST /oauth/token` | `authorization_code` ou `client_credentials` ; client authentifié en `client_secret_basic` ou `client_secret_post` |
| `GET /oauth/userinfo` | Profil de l'utilisateur (jeton d'accès utilisateur) |
| `GET /oauth/logout` | Déconnexion initiée par l'application : ferme la session SSO (Phase 3) |
| `GET /.well-known/jwks.json` | Clé publique de signature (RS256) |
| `GET /.well-known/oauth-authorization-server` | Métadonnées du serveur (RFC 8414) |

- **Jetons** : JWT RS256 de 15 min. Jeton utilisateur : `aud` = client_id de l'application, claims `sub` (GUID utilisateur), `email`, `given_name`, `family_name`, `licence`. Jeton client : `aud` = `authspe-api`.
- **API utilisateurs** (`/api/users`) : recherche, création et modification pour les administrateurs et pour les applications cochées « Autoriser l'API utilisateurs » (jeton `client_credentials`). Mot de passe, droits d'admin et désactivation : administrateurs seulement. `/api/applications` : administrateurs seulement.
- **Administrateurs** : colonne `Users.IsAdmin`, gérée depuis la page Utilisateurs. Pas de groupes ni de rôles.
- **Clé de signature** : fichier PEM RSA désigné par `Jwt:SigningKeyPath`. En développement, elle est générée automatiquement dans `backend/src/AuthSPE.Api/App_Data/keys/` (ignoré par git). En production, la générer (`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out signing-key.pem`), la placer hors du dépôt et définir `Jwt__SigningKeyPath` et `Jwt__Issuer` (URL publique d'AuthSPE).
- Exemples de requêtes : `backend/src/AuthSPE.Api/AuthSPE.Api.http`.

## SSO (Phase 3)

- **Session** : après la connexion, le cookie `__Host-authspe_session` (HttpOnly, Secure, SameSite=Lax) contient un jeton aléatoire opaque. La table `Sessions` n'en garde que le hash SHA-256. Chaque requête vérifie la session en base (`sp_Session_Validate`) : une déconnexion, une désactivation du compte ou un retrait des droits d'admin s'appliquent immédiatement. Toutes les applications qui passent par `/oauth/authorize` partagent cette session : l'utilisateur ne saisit son mot de passe qu'une fois.
- **Durées** (section `Session` de la configuration, variables `AUTHSPE_SESSION_*` en Docker) :
  - session normale : cookie de navigateur, fermée après `IdleTimeoutMinutes` (480) d'inactivité, et au plus tard après `MaxLifetimeHours` (24) ;
  - « Rester connecté sur cet appareil » : session et cookie de `PersistentLifetimeDays` (30 jours).
- **Déconnexion depuis une application** : rediriger le navigateur vers `/oauth/logout?client_id=…&post_logout_redirect_uri=…&state=…`.
  - La session SSO est toujours fermée.
  - L'utilisateur revient ensuite sur `post_logout_redirect_uri`, avec `state`, seulement si cette adresse est **exactement** l'URL de l'application ou l'une de ses URLs de retour déclarées. Sinon, il arrive sur la page de connexion.
  - Les jetons d'accès déjà émis restent valables jusqu'à leur expiration (15 min).
  - Chaque application ferme sa propre session locale.
  - Le point d'entrée est annoncé comme `end_session_endpoint` dans les métadonnées.

## MFA (Phase 4)

Vérification en deux étapes **facultative** : chaque utilisateur l'active depuis la page **Mon compte** (`/pages/account.html`, lien affiché après la connexion et dans la navigation d'administration).

- **Méthodes** (second facteur, après le mot de passe) :
  - application d'authentification (TOTP RFC 6238 : 6 chiffres, 30 s, SHA-1) configurée par QR code ;
  - clés de sécurité WebAuthn : clé USB/NFC, Windows Hello, Touch ID… (bibliothèque Fido2NetLib).
- **Connexion** : si le compte a la MFA, `POST /api/auth/login` n'ouvre pas de session. Il renvoie `mfaRequired` et les méthodes disponibles, et pose un cookie `__Host-authspe_mfa` (5 min). La session SSO n'est ouverte qu'après le second facteur (`/api/auth/mfa/totp`, `/mfa/webauthn`, `/mfa/recovery`). Après 5 échecs, il faut ressaisir le mot de passe. Un code TOTP ne sert qu'une fois.
- **Codes de secours** : 10 codes à usage unique, affichés une seule fois à l'activation de la première méthode. On peut les régénérer depuis Mon compte (mot de passe demandé). Supprimer une méthode exige aussi le mot de passe.
- **Perte du téléphone ou de la clé** : un administrateur clique sur « Réinitialiser la MFA » dans la page Utilisateurs (`POST /api/users/{guid}/mfa/reset`). Le mot de passe suffit alors de nouveau.
- **Clé de chiffrement** : les secrets TOTP sont chiffrés en base (AES-256-GCM) avec un fichier de 32 octets désigné par `Mfa:EncryptionKeyPath` (`secrets/mfa-encryption.key` en Docker). Il est généré automatiquement en développement, obligatoire en production. **Le sauvegarder** : sans lui, les applications d'authentification déjà configurées ne fonctionnent plus (réinitialisation par un admin nécessaire).
- **WebAuthn et URL publique** : les clés sont liées à l'hôte de `Jwt:Issuer`. Changer de nom de domaine rend les clés enregistrées inutilisables. En production, WebAuthn exige HTTPS (seul `localhost` est toléré en HTTP).

## Avancement par phase

- [x] Phase 1 — Socle : base de données, CRUD Applications/Utilisateurs, API, page de login
- [x] Phase 2 — OAuth 2.0 + JWT : Authorization Code + PKCE, client_credentials, JWKS, API protégée, droits d'admin
- [x] Phase 3 — SSO via cookies : sessions en base, « Rester connecté », déconnexion initiée par l'application. Pas encore fait : déconnexion back-channel des applications, fermeture de toutes les sessions d'un utilisateur.
- [x] Phase 4 — MFA facultative : TOTP, clés WebAuthn, codes de secours, réinitialisation par un admin
- [ ] Phase 5 — Protection anti-DDoS (un limiteur de débit protège déjà login et token)
- [ ] Webhook de modification d'un utilisateur
