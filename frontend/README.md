# Frontend AuthSPE

Pas de bundler, pas de Vite. Vue 3 (build global) est vendorisé dans `js/vendor/vue.global.prod.js` et chargé via une balise `<script>` classique sur chaque page. Chaque page (`pages/*.html`) monte sa propre petite application Vue, sans compilation SFC.

La seule dépendance Node est le CLI Tailwind, utilisé uniquement pour générer le CSS (ce n'est pas un bundler JS) :

```bash
npm install
npm run build:css   # génère css/tailwind.css une fois
npm run watch:css   # régénère à chaque changement, en dev
```

Le fichier `css/tailwind.css` généré est le seul lié depuis le HTML ; `css/input.css` est la source.

Le backend sert ce dossier directement en dev (voir `backend/src/AuthSPE.Api/Program.cs`).
