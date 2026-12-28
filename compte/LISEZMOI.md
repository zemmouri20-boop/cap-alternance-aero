# Compte apprenant (prototype, éteint)

- `const COMPTE=""` dans `index.html` : rien n'apparaît et rien n'est envoyé. Pour l'allumer : `"compte/api.php"`, sur un hébergement PHP 8.1 ou plus en HTTPS. GitHub Pages n'exécute pas PHP et interdit l'envoi de mots de passe.
- Créer les tables avec `tables.sql`, puis placer hors du dossier publié `cap-compte-config.php`, qui renvoie `['dsn'=>…,'user'=>…,'pass'=>…,'de'=>…,'secret'=>…]`. `de` : adresse d'envoi, sur un domaine attaché à l'hébergement. `secret` : au moins 32 caractères au hasard, jamais dans ce dépôt ; le perdre rend « Mot de passe oublié » inutilisable.
- Connexion par e-mail et mot de passe. Un code à 6 chiffres confirme l'adresse à la création et après un oubli. L'adresse n'est pas gardée en clair, seulement son empreinte.
- Le navigateur chiffre le dossier (AES-GCM). Clés tirées du mot de passe par PBKDF2-SHA256, 600 000 tours, puis HKDF. Une copie de la clé du dossier, chiffrée avec `secret`, permet la reprise par e-mail : l'éditeur pourrait donc techniquement ouvrir un dossier, et la notice doit le dire.
- Avant d'allumer : notice de confidentialité et mentions légales à réécrire, relecture de sécurité par un tiers, essai sur l'hébergement réel.
