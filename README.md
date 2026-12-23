# AuthSPE

Outil centralisé de gestion des utilisateurs et d'authentification (identity provider) pour les applications du Stade Poitevin Escrime. Voir `projet.md` pour le cahier des charges d'origine et `CLAUDE.md` pour le contexte destiné aux assistants IA.

## Structure

- `database/` — schéma PostgreSQL (tables, vues, fonctions) et script de déploiement des migrations
- `backend/` — API .NET Core 10 (sert aussi le frontend) ; tests unitaires dans `backend/tests/`
- `frontend/` — pages HTML/Vue.js (sans bundler) + Tailwind CSS

## Démarrage avec Docker

`docker-compose.yml` utilise le PostgreSQL existant (`AUTHSPE_DB_HOST`, par défaut le conteneur `postgres` de l'hôte, vu des conteneurs comme `host.docker.internal:5432`) et lance deux services : `db-migrate` (applique les migrations, puis s'arrête) et `authspe` (l'API, qui sert aussi le frontend, image construite par le `Dockerfile`).

1. Créer la base et son compte (une seule fois, voir `database/README.md`), puis copier `.env.example` en `.env` et le remplir (serveur, compte et mot de passe PostgreSQL, URL publique `AUTHSPE_ISSUER`, ports). `.env` n'est jamais commité.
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

En production, placer AuthSPE derrière un reverse proxy HTTPS, mettre l'URL `https://` publique dans `AUTHSPE_ISSUER` et déclarer le proxy dans `AUTHSPE_TRUSTED_PROXIES` (voir « Protection (Phase 5) »).

## Démarrage rapide (dev local, sans Docker)

1. Déployer la base de données : voir `database/README.md`
2. Configurer la chaîne de connexion du backend : `dotnet user-secrets set "ConnectionStrings:AuthSPE" "Host=localhost;Database=authspe;Username=authspe;Password=..."` dans `backend/src/AuthSPE.Api`
3. Générer le CSS frontend : `cd frontend && npm install && npm run build:css`
4. Créer le premier administrateur (l'API étant protégée, c'est le seul moyen) :
   ```bash
   cd backend/src/AuthSPE.Api
   dotnet run -- create-admin --email admin@exemple.fr --first-name Prénom --last-name Nom
   ```
   Le mot de passe (12 caractères minimum) est demandé sur l'entrée standard, ou lu dans la variable `AUTHSPE_ADMIN_PASSWORD`. Si le compte existe déjà, il reçoit seulement les droits d'administrateur.
5. Lancer l'API en HTTPS (le cookie de session `__Host-` et l'issuer l'exigent) : `dotnet run --launch-profile https`, puis ouvrir https://localhost:7214
6. Tests : `dotnet test backend/AuthSPE.slnx`

## Documentation de l'API (Scalar)

Référence interactive de l'API pour les développeurs des applications du club : https://localhost:7214/scalar (document OpenAPI 3.1 brut : `/openapi/v1.json`).

- **Contenu** : guide d'intégration, points d'entrée OAuth 2.0 et de découverte, API utilisateurs et applications, endpoints internes des pages AuthSPE (signalés comme tels), schémas, et le webhook de modification d'un utilisateur (section « Webhooks »). Les textes sont dans les contrôleurs (`[EndpointSummary]`, `[EndpointDescription]`, `[Description]` sur les DTO) et dans `backend/src/AuthSPE.Api/OpenApi/`.
- **Essayer une requête** : schéma `clientCredentials` avec le `client_id` et le `client_secret` d'une application cochée « Autoriser l'API utilisateurs » pour `/api/users` ; pour les endpoints réservés aux administrateurs, se connecter à AuthSPE dans le même navigateur (le cookie de session est envoyé automatiquement).
- **Exposition** : toujours en développement ; ailleurs seulement si `ApiDocs:Enabled` vaut `true` (`AUTHSPE_API_DOCS=true` avec Docker). La page n'expose aucune donnée, mais elle décrit toute la surface de l'API : ne l'activer en production que si c'est voulu.
- **Sécurité** : la page Scalar a sa propre Content-Security-Policy, avec un nonce par requête pour ses scripts ; les autres pages gardent la politique stricte. Télémétrie, assistant IA, liens vers des services tiers et barre d'outils promotionnelle de Scalar sont désactivés.

## OAuth 2.0 / JWT (Phase 2)

| Point d'entrée | Rôle |
|---|---|
| `GET /oauth/authorize` | Authorization Code + PKCE S256 obligatoire ; redirige vers la page de connexion si besoin |
| `POST /oauth/token` | `authorization_code` ou `client_credentials` ; client authentifié en `client_secret_basic` ou `client_secret_post` |
| `GET /oauth/userinfo` | Profil de l'utilisateur (jeton d'accès utilisateur) |
| `GET /oauth/logout` | Déconnexion initiée par l'application : ferme la session SSO (Phase 3) |
| `GET /.well-known/jwks.json` | Clé publique de signature (RS256) |
| `GET /.well-known/oauth-authorization-server` | Métadonnées du serveur (RFC 8414) |

- **Jetons** : JWT RS256 de 15 min. Jeton utilisateur : `aud` = client_id de l'application, claims `sub` (GUID utilisateur), `preferred_username` (login), `email`, `given_name`, `family_name`, `licence`. Jeton client : `aud` = `authspe-api`.
- **API utilisateurs** (`/api/users`) : recherche, création et modification pour les administrateurs et pour les applications cochées « Autoriser l'API utilisateurs » (jeton `client_credentials`). Mot de passe, droits d'admin et désactivation : administrateurs seulement. `/api/applications` : administrateurs seulement.
- **Administrateurs** : colonne `Users.IsAdmin`, gérée depuis la page Utilisateurs. Pas de groupes ni de rôles.
- **Clé de signature** : fichier PEM RSA désigné par `Jwt:SigningKeyPath`. En développement, elle est générée automatiquement dans `backend/src/AuthSPE.Api/App_Data/keys/` (ignoré par git). En production, la générer (`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out signing-key.pem`), la placer hors du dépôt et définir `Jwt__SigningKeyPath` et `Jwt__Issuer` (URL publique d'AuthSPE).
- Exemples de requêtes : `backend/src/AuthSPE.Api/AuthSPE.Api.http`, ou la documentation interactive `/scalar` (voir « Documentation de l'API »).

## SSO (Phase 3)

- **Session** : après la connexion, le cookie `__Host-authspe_session` (HttpOnly, Secure, SameSite=Lax) contient un jeton aléatoire opaque. La table `sessions` n'en garde que le hash SHA-256. Chaque requête vérifie la session en base (`sp_session_validate`) : une déconnexion, une désactivation du compte ou un retrait des droits d'admin s'appliquent immédiatement. Toutes les applications qui passent par `/oauth/authorize` partagent cette session : l'utilisateur ne saisit son mot de passe qu'une fois.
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

## Protection (Phase 5)

Protection contre les afflux de requêtes et le test massif de mots de passe, dans l'application (sans dépendance supplémentaire). Les réglages sont dans la section `Protection` d'`appsettings.json` ; les limites de Kestrel sont dans `Kestrel:Limits`.

- **Limites par adresse IP** (fenêtre glissante d'une minute) :

  | Périmètre | Limite par défaut | Réglage |
  |---|---|---|
  | Toutes les requêtes, y compris les fichiers statiques | 300 | `GlobalPermitPerMinute` (`AUTHSPE_RATE_LIMIT_GLOBAL_PER_MINUTE`) |
  | Connexion, `/oauth/token`, confirmations par mot de passe | 20 | `AuthPermitPerMinute` (`AUTHSPE_RATE_LIMIT_AUTH_PER_MINUTE`) |
  | Seconde étape de connexion (`/api/auth/mfa/*`) | 30 | `MfaPermitPerMinute` |

  Au-delà, la réponse est 429, avec un en-tête `Retry-After` et un message en français. Les rejets sont journalisés (au plus un avertissement par IP et par minute).
- **Blocage temporaire par compte**, quelle que soit l'IP (attaque répartie sur de nombreuses adresses) :
  - après 5 échecs consécutifs sur un même identifiant (mot de passe, ou code TOTP / code de secours / clé à la seconde étape), le compte est bloqué 1 min ; un nouvel échec le bloque 5 min, puis 15 min, plafond ;
  - jamais de blocage définitif, sinon n'importe qui pourrait bloquer un adhérent à volonté ;
  - le compteur repart de zéro après une connexion réussie, ou après 24 h sans échec ;
  - pendant un blocage, le mot de passe n'est même pas vérifié : un bon mot de passe est refusé aussi (429 « Trop de tentatives sur ce compte… ») ;
  - un login inconnu est bloqué exactement comme un vrai : la réponse ne révèle pas quels comptes existent. La table `LoginThrottle` ne stocke qu'un hash SHA-256 du login ;
  - les confirmations par mot de passe de « Mon compte » comptent aussi ;
  - une session déjà ouverte n'est pas affectée.
- **Coût CPU du hachage** :
  - les vérifications de mot de passe (PBKDF2, volontairement lent) sont limitées au nombre de cœurs en parallèle (`PasswordHashConcurrency`) ;
  - jusqu'à 100 vérifications attendent leur tour (`PasswordHashQueueLimit`), au-delà la réponse est 503 avec `Retry-After: 5` ;
  - un login inconnu coûte le même temps qu'un vrai : le temps de réponse ne révèle pas non plus quels comptes existent. Il en va de même pour `client_id` à `/oauth/token`.
- **Limites du serveur** :
  - 1000 connexions simultanées ;
  - corps de requête de 1 Mo au plus (413 au-delà) ;
  - en-têtes de 32 Ko au plus, reçus en 15 s au plus (attaques lentes) ;
  - requêtes annulées après 30 s (504, `RequestTimeoutSeconds`) ;
  - pas d'en-tête `Server`.
- **En-têtes de sécurité** sur toutes les réponses :
  - `Content-Security-Policy`, qui autorise seulement les scripts du site, avec `'unsafe-eval'` requis par Vue ;
  - `X-Frame-Options: DENY` (pas d'affichage dans un cadre) ;
  - `X-Content-Type-Options: nosniff` ;
  - `Referrer-Policy: no-referrer` ;
  - HSTS en HTTPS hors développement.

### Derrière un reverse proxy

Toutes les limites sont par adresse IP. Derrière un proxy, AuthSPE ne voit que l'adresse du proxy : il faut lui dire de croire l'en-tête `X-Forwarded-For` **venant de ce proxy uniquement**. Sinon, tous les utilisateurs partagent une seule limite, et un attaquant les bloque tous.

- `ReverseProxy:KnownNetworks` (CIDR) et/ou `ReverseProxy:KnownProxies` (adresses), séparés par des virgules. En Docker, c'est la variable `AUTHSPE_TRUSTED_PROXIES`. Pour un proxy sur l'hôte, le conteneur voit l'adresse de la passerelle du réseau Docker : déclarer ce sous-réseau, donné par `docker network inspect authspe_default` (par exemple `172.18.0.0/16`, ou `192.168.208.0/20` sous Docker Desktop).
- Vide (défaut) : aucun en-tête transféré n'est pris en compte, ce qui est le bon réglage pour un accès direct.
- Seul le dernier saut est cru (`ForwardLimit = 1`) : une adresse ajoutée par le client lui-même est ignorée.
- Exemple nginx :
  ```nginx
  location / {
      proxy_pass http://127.0.0.1:8090;
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $remote_addr;
      proxy_set_header X-Forwarded-Proto $scheme;
  }
  ```
  On peut ajouter `limit_req` / `limit_conn` côté proxy pour filtrer encore plus tôt. Une attaque volumétrique (saturation du réseau) ne peut être arrêtée que par l'hébergeur ou un service comme Cloudflare, en amont du serveur.

## Login des utilisateurs

Chacun se connecte avec un **login** unique, et non avec son email : un parent et ses enfants peuvent ainsi avoir la même adresse, chacun avec son compte.

- **Par défaut** : `prenom.nom`, sans accent ni majuscule (`Élodie Le Gall` → `elodie.le-gall`). En cas d'homonyme, un numéro est ajouté : `jean.dupont2`.
- **Format** : de 3 à 100 lettres sans accent, chiffres, `.`, `-` et `_`, avec une lettre ou un chiffre au début et à la fin. Les majuscules saisies sont acceptées.
- **Changement** : par un administrateur (page Utilisateurs), par l'utilisateur (« Mon compte », avec son mot de passe) ou par l'API utilisateurs. Changer le nom d'un utilisateur ne change pas son login.
- **Applications clientes** : reconnaître un utilisateur **uniquement par `sub`**. L'email peut être partagé et le login peut changer.
- **Adresse partagée** : qui lit la boîte peut réinitialiser le mot de passe de tous les comptes qui l'utilisent. Pour un administrateur, préférer une adresse personnelle et activer la MFA.
- **Mise à jour depuis une version antérieure** : la migration `V011` attribue un login à chaque compte existant et doit être déployée en même temps que l'API. « Mot de passe oublié » avec son email rappelle son login à l'utilisateur.
- **Administrateur en ligne de commande** : `create-admin --login <login>` donne les droits à un compte existant. À la création, `--login` est facultatif, sauf si l'email est déjà utilisé.

## Mot de passe oublié

Le lien « Mot de passe oublié ? » de la page de connexion envoie par email un lien à usage unique, valable 30 min, vers la page où choisir un nouveau mot de passe (12 à 128 caractères). Un administrateur peut aussi l'envoyer depuis la page Utilisateurs (« Envoyer un lien de réinitialisation »).

- **Saisie** : un login (un lien, pour ce compte) ou un email (un seul message, avec le login et le lien de chaque compte actif qui a cette adresse).
- **Confidentialité** : la réponse est toujours la même, que le compte existe ou non. La recherche du compte et l'envoi se font en arrière-plan : le temps de réponse ne révèle rien non plus.
- **Limites** : 3 liens par heure et par compte (`PasswordReset:MaxPerHour`), en plus de la limite de connexion par adresse IP.
- **Lien** : la base (`password_resets`) n'en garde que le hash SHA-256. Il devient inutilisable après usage, si le compte est désactivé, si son email change ou si son mot de passe est changé autrement.
- **Après le changement** : toutes les sessions de l'utilisateur sont fermées et un email de confirmation est envoyé. L'utilisateur se connecte ensuite normalement ; la MFA, s'il l'a activée, reste demandée. Un blocage temporaire du compte est levé, sauf si la MFA est active.
- **Configuration** : section `Mail` (`AUTHSPE_MAIL_*` en Docker). Pour OVH : `ssl0.ovh.net`, port 465, `SslOnConnect`, avec l'adresse complète de la boîte comme compte. Le mot de passe ne va jamais dans `appsettings*.json`. Hôte vide : aucun envoi, la demande répond 503.
- **En développement** : les emails partent vers `localhost:1025`, sans TLS. Lancer un serveur de test, par exemple `docker run -d -p 127.0.0.1:1025:1025 -p 127.0.0.1:1080:1080 maildev/maildev`, et lire les messages sur http://localhost:1080.
- **File en mémoire** : un lien en clair n'est jamais écrit en base. Si AuthSPE redémarre avant l'envoi, l'utilisateur refait sa demande. Un envoi raté est réessayé après 5 s, puis 30 s.

## Webhook de modification d'un utilisateur

À chaque **création** ou **modification** d'un utilisateur, AuthSPE prévient **toutes les applications actives qui ont une URL de webhook**. Est une modification : nom, prénom, login, email, licence ou activation, y compris une désactivation. Un changement de mot de passe, de droits d'admin ou de MFA ne déclenche rien.

- **Avis minimal** : la notification ne contient que le type d'événement et le GUID de l'utilisateur, aucune donnée personnelle. Pour connaître les nouvelles valeurs, l'application lit l'utilisateur avec `GET /api/users/{guid}` et un jeton `client_credentials` : il lui faut donc la case « Autoriser l'API utilisateurs ».
- **Format** : `POST` sur l'URL du webhook, avec `Content-Type: application/secevent+jwt`. Le corps est un JWT signé (« Security Event Token », RFC 8417), par exemple :
  ```json
  { "iss": "https://auth.exemple.fr", "aud": "<client_id de l'application>", "iat": 1797873121, "exp": 1797876721,
    "jti": "0335317c-…", "token_use": "webhook",
    "events": { "urn:authspe:event:user-updated": { "user_guid": "262c9b16-…" } } }
  ```
  Événements : `urn:authspe:event:user-created`, `urn:authspe:event:user-updated`, et `urn:authspe:event:test` (bouton « Envoyer un test », sans `user_guid`).
- **Vérifications par l'application**, avec la bibliothèque JWT qu'elle utilise déjà pour les jetons d'AuthSPE :
  - signature RS256 avec la clé de `/.well-known/jwks.json` (même `kid` que les autres jetons) ;
  - `iss` = l'URL d'AuthSPE ;
  - `aud` = son propre `client_id` ;
  - `typ` = `secevent+jwt` ;
  - `token_use` = `webhook` ;
  - expiration (1 h).
- **Réponse** : un code 2xx (202 conseillé), rapide (10 s au plus), avant tout traitement long.
  - Toute autre réponse, une redirection (jamais suivie), un délai dépassé ou une erreur réseau est un échec.
  - Après un échec, AuthSPE réessaie après 1 min, 5 min, 30 min, 2 h et 12 h, puis abandonne.
  - Le `jti` est le même à chaque essai : l'ignorer s'il a déjà été traité.
  - L'ordre d'arrivée n'est pas garanti : relire l'utilisateur donne toujours son état actuel.
- **Fiabilité** : la notification est enregistrée en base (`WebhookDeliveries`) dans la même transaction que la modification. Rien n'est perdu si l'application ou AuthSPE est arrêté ; l'envoi reprend au redémarrage.
- **Suivi** : dans la page Applications, « Modifier » une application qui a un webhook affiche ses 20 derniers envois (état, essais, dernière réponse) et un bouton « Envoyer un test ». Les endpoints correspondants sont `GET /api/applications/{guid}/webhook/deliveries` et `POST /api/applications/{guid}/webhook/test`. L'historique est purgé après 30 jours.
- **URL** : adresse `http(s)` complète, sans identifiants. HTTPS sur Internet ; HTTP seulement pour une application jointe sur le réseau interne du serveur.
- **Réglages** : section `Webhooks` (délais `RetryDelaysSeconds` / `AUTHSPE_WEBHOOK_RETRY_DELAYS`, délai de réponse, fréquence de vérification ; `Enabled: false` pour qu'une instance n'envoie rien).

## Avancement par phase

- [x] Phase 1 — Socle : base de données, CRUD Applications/Utilisateurs, API, page de login
- [x] Phase 2 — OAuth 2.0 + JWT : Authorization Code + PKCE, client_credentials, JWKS, API protégée, droits d'admin
- [x] Phase 3 — SSO via cookies : sessions en base, « Rester connecté », déconnexion initiée par l'application. Pas encore fait : déconnexion back-channel des applications, fermeture à la demande de toutes les sessions d'un utilisateur (seule la réinitialisation du mot de passe le fait).
- [x] Phase 4 — MFA facultative : TOTP, clés WebAuthn, codes de secours, réinitialisation par un admin
- [x] Phase 5 — Protection : limites par IP (globale, connexion, MFA), blocage temporaire par compte, hachage borné, limites Kestrel, en-têtes de sécurité, reverse proxy de confiance
- [x] Webhook de modification d'un utilisateur : jeton signé (SET), avis minimal, file en base avec reprises, suivi dans la page Applications
- [x] Login personnalisable, distinct de l'email (adresse partagée entre parents et enfants)
- [x] Mot de passe oublié : lien à usage unique par email, envoi par un administrateur
