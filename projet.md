# Auth SPE
Outil centraliser de gestion des utilisateurs des outils du stade poitevin escrime.

## Fonctionnalité
- gestion des applications  
    - nom
    - url
    - client_id
    - client_secret
    - urls de retour authentification
    - webhook de modification d'un utilisateur
    - guid

- gestion des utilisateurs
    - nom
    - prenom
    - licence
    - email
    - mot de passe (hasher dans la base de données)
    - guid


Mise en place de OAuth 2.0 avec jeton JWT
Mise en place de SSO en utilisant les coockies
API de permmetant de rechercher un utilisateur, de le créer, de le modifier
Pas de gestion de groupe ou de rôle.
Page d'authtification
Sécurisation contre les attaques DDOS
Proposition de MFA (TOTP et webauth)

## Stack technique 
### Base de données
SQL Serveur 2025
localhost,1434
sa/Poitiers2026!
La back n'a pas d'accès direct aux bases, mise en place d'une couche CRUD (vues, procédures stockées, fonctions)
### Backend
.net core 10
sans ORM
le back sert le front
### Fontend
HTML/CSS
vuesjs direct sans vite
Tailwin CSS
s'inspiré du site www.stadepoitevin-escrime.fr
