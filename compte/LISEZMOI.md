# Compte apprenant (prototype, éteint)

- `const COMPTE=""` dans `index.html` : rien n'apparaît et rien n'est envoyé. Pour l'allumer : `"compte/api.php"`, sur un hébergement PHP 8.1 ou plus en HTTPS. GitHub Pages n'exécute pas PHP et interdit l'envoi de mots de passe.
- Créer les tables avec `tables.sql`, puis placer hors du dossier publié `cap-compte-config.php`, qui renvoie `['dsn'=>…,'user'=>…,'pass'=>…,'secret'=>…]` (secret d'au moins 32 caractères au hasard, jamais dans ce dépôt).
- Le navigateur chiffre le dossier (AES-GCM). Clés tirées du mot de passe par PBKDF2-SHA256, 600 000 tours, puis HKDF. Un code de secours ouvre la même clé de dossier.
- Avant d'allumer : notice de confidentialité et mentions légales à réécrire, relecture de sécurité par un tiers, essai sur l'hébergement réel.
