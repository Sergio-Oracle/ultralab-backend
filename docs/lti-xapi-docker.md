# LTI 1.3, xAPI et conteneurs (phase G)

> **Ce qui est validé et ce qui ne l'est pas.** Le code est testé contre un **LMS simulé** (clés RSA réelles, jetons réellement signés, serveur de notes et de jetons simulé) : 28 tests dans `services/gateway/test_lti.py`, plus un essai complet derrière le relais HTTPS de l'aperçu. **Aucun vrai LMS (Moodle, Canvas, Open edX…) n'a encore été essayé** et **Docker n'est pas installé sur le serveur d'aperçu** : les fichiers `Dockerfile`, `docker-compose.yml` et `nginx.conf` n'ont jamais été exécutés (seule la syntaxe de `nginx.conf` et du YAML a été contrôlée, et la passerelle a été essayée derrière nginx). Les champs à remplir côté LMS ci-dessous viennent de la documentation générale de LTI 1.3 : leurs libellés varient selon le LMS et sa version.

## LTI 1.3 : UltraLab comme outil d'un LMS

| LMS | UltraLab |
|---|---|
| cours | **classe** (créée au premier lancement par l'enseignant) |
| enseignant (rôle Instructor / Administrator) | **enseignant** de la classe |
| apprenant (Learner / Student) | **étudiant** (inscrit automatiquement à la classe) |
| activité « UltraLab » | **devoir** (choisi par l'enseignant, ou fixé par le paramètre `assignment=<id>`) |
| note de l'activité | note du devoir (AGS) |

Routes (derrière le même site que l'application) : `GET|POST /lti/login`, `POST /lti/launch`, `POST /lti/select`, `GET /lti/jwks.json`, `GET /lti/config.json`.

### Mettre en service
1. Sur le serveur : `pip install cryptography` (ou l'image Docker, qui l'embarque). Définir `GATEWAY_PUBLIC_URL` (adresse publique en https, sans « / » final).
2. Dans le LMS, déclarer l'outil à partir de `https://<site>/lti/config.json` : URL de lancement `…/lti/launch`, URL d'initiation de connexion `…/lti/login`, URI de redirection `…/lti/launch`, clés publiques `…/lti/jwks.json`, **Deep Linking** accepté, service **notes (AGS)** activé, ouverture **dans une nouvelle fenêtre**.
3. Le LMS donne en retour : identifiant de plateforme (issuer), identifiant client, identifiant de déploiement, et trois adresses (authentification, jeton d'accès, clés). Les enregistrer **sur le serveur** (UltraLab n'a pas de rôle administrateur global, donc pas d'écran pour cela) :
   ```
   sudo -u nobody env GATEWAY_DB=/var/lib/ultralab-gateway/gateway.db GATEWAY_PUBLIC_URL=https://<site> \
     python3 /srv/ultralab-gateway/lti.py add-platform --issuer … --client-id … --deployment-id … \
     --auth-url … --token-url … --jwks-url …
   ```
   `lti.py list`, `lti.py remove <id>` et `lti.py outbox` (envois en échec) complètent la commande.
4. Une première fois, l'enseignant ouvre l'activité depuis le cours : la classe est créée, il choisit le devoir (ou le LMS lui propose la liste par Deep Linking).

### Notes (AGS)
Quand l'étudiant **rend** son travail, UltraLab envoie « rendu, en attente de correction » ; quand l'enseignant **note**, la note, le maximum du barème et le commentaire. Les envois passent par une file avec reprises (délais croissants, 8 essais) : **un LMS en panne ne bloque jamais le rendu ni la notation**. Seules les activités lancées avec le service de notes (une ligne de note fournie par le LMS) reçoivent des notes. Aucune règle de réussite n'est imposée : c'est la note de l'enseignant qui est transmise.

### Sécurité (choix faits)
- Le jeton du LMS est vérifié : signature RS256 (seul algorithme accepté ; « none » refusé), émetteur, destinataire, expiration, `nonce`, déploiement, version, type de message. Chaque `state` ne sert qu'une fois et expire en 10 minutes. Les clés du LMS sont relues si une clé inconnue apparaît (au plus toutes les 30 s).
- **Pas de prise de compte par e-mail** : un compte LTI a une adresse interne `lti.<empreinte>@lti.invalid`, sans mot de passe utilisable ; l'e-mail annoncé par le LMS n'est jamais lu. Une personne est reconnue par (plateforme, identifiant `sub`).
- Toutes les adresses du LMS doivent être en `https` (les `http` ne sont acceptées qu'avec `LTI_ALLOW_HTTP=1`, réservé aux tests).
- La clé privée de l'outil vit dans un fichier réservé à son propriétaire (`LTI_KEY_FILE`, par défaut à côté de la base), créé au premier usage. **À sauvegarder avec la base** : la perdre oblige à ré-enregistrer l'outil dans le LMS.

### Limites connues
- **Une seule personne enseigne une classe** : un second enseignant du même cours est refusé (message clair) tant que la co-animation n'existe pas.
- **Ouverture en nouvelle fenêtre seulement** : le site refuse l'intégration dans un cadre (`X-Frame-Options: DENY`) et les navigateurs bloquent les cookies de session dans un cadre d'un autre site.
- Pas de service d'annuaire des membres (NRPS) : les étudiants arrivent à leur premier lancement, pas avant.
- Une ligne de note par lien de ressource : si le LMS ne la fournit pas, aucune note n'est renvoyée (l'export CSV reste disponible).

## xAPI

Trois énoncés par rendu : **a commencé** (attempted), **a rendu** (completed), **a été noté** (scored, avec note brute, maximum et note ramenée à 1). Identifiants déterministes : renvoyer deux fois le même énoncé est sans effet dans un LRS.
- **Export** : `GET /api/assignments/<id>/xapi.json` (enseignant) → `{"statements": [...]}`.
- **Envoi automatique** vers un LRS : `XAPI_ENDPOINT` (sans `/statements`), `XAPI_USER`, `XAPI_PASS` ; mêmes reprises que les notes.
- **Données minimales** : acteur anonyme `u<identifiant>`, aucun e-mail, nom seulement si `XAPI_INCLUDE_NAMES=1`. Jamais de « réussite » déclarée (aucune règle imposée).
- Non essayé avec un vrai LRS (Learning Locker, Veracity…) : seul un LRS simulé a servi.

## Conteneurs

```
infra/docker-compose.yml      gateway (Python + cryptography) + web (nginx + site statique)
services/gateway/Dockerfile   image de la passerelle, utilisateur sans droits, système de fichiers en lecture seule
ultralab-frontend/Dockerfile  construit le site (npm ci, npm run setup, next build) puis le sert avec nginx
ultralab-frontend/deploy/nginx.conf
```
Réseaux : `public` (seul `web` est publié), `interne` (web ↔ gateway, **sans accès à Internet**), `sortie` (seule la passerelle, pour joindre le LMS et le LRS). Secrets : `infra/.env` et `infra/certs/` hors dépôt. Le relais **réécrit** `X-Forwarded-For` (jamais la valeur du client), ce qui garde le frein de connexion par adresse efficace ; la passerelle ne l'accepte que si `GATEWAY_TRUST_PROXY=1` (réseau interne uniquement).

```
git clone …/ultralab-backend && git clone …/ultralab-frontend     # côte à côte
cd ultralab-backend/infra && cp .env.example .env                  # puis éditer PUBLIC_URL
mkdir certs && cp <fullchain.pem> <privkey.pem> certs/             # HTTPS obligatoire (caméra)
docker compose up -d --build
```
Reste à faire avant une vraie production : essayer ces fichiers sur une machine avec Docker, intégration continue, sauvegarde automatique du volume `gateway-data`, supervision.
