# Base de données AuthSPE

## Prérequis
- SQL Server 2025 accessible (en dev local : `localhost,1434`)
- Une base de données vide déjà créée, ex. `CREATE DATABASE AuthSPE;`
- L'utilitaire `sqlcmd` installé et disponible dans le `PATH`
- Bash (Git Bash sous Windows, natif sous Linux/macOS)

## Identifiants
Les identifiants de connexion **ne sont jamais committés**. Ils sont passés au script de déploiement via des variables d'environnement, définies localement (jamais dans un fichier suivi par git) :

```bash
export AUTHSPE_DB_SERVER="localhost,1434"
export AUTHSPE_DB_NAME="AuthSPE"
export AUTHSPE_DB_USER="..."
export AUTHSPE_DB_PASSWORD="..."
```

## Déployer les migrations

```bash
./database/deploy-database.sh
```

Le script exécute dans l'ordre chaque script de `migrations/` non encore appliqué (suivi via la table `dbo.SchemaVersion`) et s'arrête à la première erreur. Il peut être relancé sans risque : les scripts déjà appliqués sont ignorés.

## Ajouter une migration
Créer un nouveau fichier `migrations/VNNN__description.sql` (numéro suivant, deux underscores). L'écrire pour n'être exécuté qu'une seule fois (le script ne le rejoue pas une fois tracé dans `SchemaVersion`). Ne jamais modifier un script déjà appliqué en production — créer un nouveau script correctif à la place.

## Migrations existantes
- `V001`–`V008` (Phase 1) : suivi des versions, tables Applications / ApplicationRedirectUris / Users, vues et procédures CRUD.
- `V009` (Phase 2) : `Users.IsAdmin` et `sp_User_SetAdmin`.
- `V010` (Phase 2) : `Applications.AllowUserApi` (droit d'utiliser l'API utilisateurs en `client_credentials`) et `sp_Application_GetByClientId`.
- `V011` (Phase 2) : table `AuthorizationCodes` (codes OAuth hachés, à usage unique) et ses procédures.
- `V012` (Phase 3) : table `Sessions` (sessions SSO, jeton de cookie haché, expiration glissante, révocation) et ses procédures.
- `V013` (Phase 4) : MFA — tables `UserTotp` (secret chiffré, anti-rejeu), `UserWebAuthnCredentials`, `UserRecoveryCodes`, `MfaChallenges` (connexions en attente, enregistrements WebAuthn), colonne `MfaEnabled` de `vw_Users` et procédures.
- `V014` (Phase 5) : table `LoginThrottle` (blocage temporaire par identifiant de connexion, clé = SHA-256 de l'email) et ses procédures ; `sp_MfaChallenge_GetLogin` renvoie aussi l'email.
- `V015` : webhook de modification d'un utilisateur — table `WebhookDeliveries` (file d'envoi, reprises, historique), `sp_User_Create/Update/Delete` y ajoutent une notification par application dans leur transaction, procédures du dispatcher et de l'historique.
