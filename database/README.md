# Base de données AuthSPE

## Prérequis
- PostgreSQL 19 accessible (en dev local : conteneur `postgres`, `localhost:5432`)
- Le client `psql` dans le `PATH` et Bash, ou Docker (voir plus bas)

## Créer la base et son compte (une seule fois)

Depuis un compte administrateur du serveur. Le compte `authspe` n'est pas superutilisateur : il ne possède que sa base. Le tri suit l'ordre alphabétique français.

```bash
docker exec -it postgres psql -U root -d postgres
```

```sql
CREATE ROLE authspe LOGIN;
\password authspe
CREATE DATABASE authspe OWNER authspe TEMPLATE template0 ENCODING 'UTF8'
    LOCALE_PROVIDER icu ICU_LOCALE 'fr-FR' LOCALE 'C.UTF-8';
```

Mot de passe : éviter `;`, `=` et `$` (chaîne de connexion, docker compose).

## Identifiants
Les identifiants de connexion **ne sont jamais committés**. Ils sont passés au script de déploiement par des variables d'environnement :

```bash
export AUTHSPE_DB_HOST="localhost"
export AUTHSPE_DB_PORT="5432"
export AUTHSPE_DB_NAME="authspe"
export AUTHSPE_DB_USER="authspe"
export AUTHSPE_DB_PASSWORD="..."
```

## Déployer les migrations

```bash
./database/deploy-database.sh
```

Sans `psql` sur le poste, `docker compose run --rm db-migrate` fait la même chose avec les valeurs de `.env`.

Le script exécute dans l'ordre chaque script de `migrations/` non encore appliqué (suivi par la table `schema_version`) et s'arrête à la première erreur. Chaque script est appliqué en entier ou pas du tout. Le déploiement peut être relancé sans risque : les scripts déjà appliqués sont ignorés.

## Ajouter une migration
Créer un nouveau fichier `migrations/VNNN__description.sql` (numéro suivant, deux underscores), sans `BEGIN` ni `COMMIT` : le script de déploiement ouvre la transaction. Ne jamais modifier un script déjà appliqué, mais créer un nouveau script correctif.

- `CREATE OR REPLACE VIEW` ne peut qu'ajouter des colonnes à la fin.
- `CREATE OR REPLACE FUNCTION` ne peut changer ni le type de retour ni les noms des paramètres : faire d'abord un `DROP FUNCTION`.

## Migrations existantes
- `V001` : suivi des versions (`schema_version`).
- `V002` : toutes les tables, contraintes et index.
- `V003` : vues, qui n'exposent jamais les hachés.
- `V004` : fonctions des applications.
- `V005` : file d'envoi des webhooks.
- `V006` : fonctions des utilisateurs, qui ajoutent les notifications dans leur transaction.
- `V007` : codes d'autorisation OAuth et sessions SSO.
- `V008` : MFA (TOTP, clés WebAuthn, codes de secours, connexions en attente).
- `V009` : blocage temporaire par identifiant de connexion.
- `V010` : liens de réinitialisation du mot de passe.
- `V011` : login de connexion (`prenom.nom` par défaut, attribué aussi aux comptes existants) ; l'email n'est plus unique.

L'historique SQL Server (`V001` à `V015`) reste dans git, avant le passage à PostgreSQL.

## Reprendre les données de SQL Server (une seule fois)

`import-from-sqlserver/` copie l'ancienne base vers une base PostgreSQL migrée et vide. SQL Server est seulement lu ; tout est écrit en une transaction. Arrêter l'API avant. Les identifiants, GUID, mots de passe hachés et secrets hachés sont conservés. Les sessions et les codes en attente ne sont pas repris : chacun se reconnecte. Garder le même `secrets/mfa-encryption.key`, sans quoi les secrets TOTP sont illisibles.

```bash
export AUTHSPE_SOURCE_CONNECTION="Server=localhost,1434;Database=AuthSPE;User Id=...;Password=...;Encrypt=True;TrustServerCertificate=True"
export AUTHSPE_TARGET_CONNECTION="Host=localhost;Database=authspe;Username=authspe;Password=..."
dotnet run --project database/import-from-sqlserver
```
