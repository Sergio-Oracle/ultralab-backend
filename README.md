# UltraLab — backend

Services de la plateforme UltraLab (Université Numérique Cheikh Hamidou Kane). Dépôt compagnon : `ultralab-frontend`.

**Licence : [MIT](LICENSE)** — logiciel libre : chacun peut utiliser, modifier et redistribuer ce code, y compris commercialement.

## État

- **`services/gateway` : service de comptes en service sur l'aperçu** (e-mail + mot de passe). Python standard, aucune dépendance : mots de passe hachés avec scrypt, sessions par cookie HttpOnly / Secure / SameSite=Lax (seule l'empreinte du jeton est stockée), freinage des essais de connexion répétés (5 échecs en 15 minutes par e-mail et par adresse, réglable), aucun e-mail envoyé. Tests : `cd services/gateway && python3 -m unittest`. Réglages (variables d'environnement) : `GATEWAY_MIN_PASSWORD` (8), `GATEWAY_SESSION_DAYS` (14), `GATEWAY_MAX_FAILURES` (5), `GATEWAY_FAILURE_WINDOW_S` (900). Service systemd : `infra/ultralab-gateway.service`. API : `POST /api/auth/register|login|logout`, `GET /api/auth/me`.
- **Classes virtuelles, devoirs, rendus et notes (phase C)** : `services/gateway/classes.py`, 12 tests (`test_classes.py`). Aucun rôle global : qui crée une classe en est l'enseignant, les autres la rejoignent avec un code à 6 caractères et y sont étudiants. **Aucun barème ni pénalité imposé** : chaque devoir porte ses critères (points), son éventuelle pénalité par aide utilisée (0 par défaut), sa durée, son échéance et son mode (guidé, libre, évaluation). Un rendu envoyé après la durée (+30 s) ou l'échéance est marqué « en retard » mais jamais refusé : c'est à l'enseignant de décider. Le cahier de mesures et le journal d'actions sont conservés avec le rendu. Routes : `/api/classes`, `/api/classes/join`, `/api/classes/<id>[/code|/assignments]`, `/api/assignments/<id>[/start|/submission|/submissions|/export.csv]`, `/api/submissions/<id>[/grade]`. Le front d'aperçu transmet ces routes (corps jusqu'à 256 Ko).
- **Salle de TP partagée (phase D)** : `services/gateway/rooms.py`, 9 tests (`test_rooms.py`). Canal propre, sans dépendance ni LiveKit : flux d'événements serveur (SSE) pour recevoir, POST pour envoyer, état en mémoire. L'enseignant voit arriver, partir et travailler chaque étudiant (instrument, réglages, mesures), reçoit les mains levées, **règle à distance** l'instrument d'un étudiant (« dépannage ») et **projette** son instrument à la classe (un retardataire reçoit la projection en cours). Un étudiant ne voit jamais les autres et ne peut ni régler ni projeter. Limites : 3 connexions par personne, 600 personnes par salle, une mise à jour d'état toutes les 0,2 s au plus ; départ détecté en 1 s. **Non testé en charge** : une connexion occupe un fil Python, un service dédié sera nécessaire pour des centaines d'étudiants en même temps.
- **LTI 1.3, notes AGS, Deep Linking, xAPI, conteneurs (phase G)** : `services/gateway/lti.py` et `xapi.py`, 28 tests contre un LMS simulé (`test_lti.py`), guide dans [`docs/lti-xapi-docker.md`](docs/lti-xapi-docker.md). UltraLab se déclare comme outil dans Moodle, Canvas…, les cours deviennent des classes, les activités des devoirs, les notes remontent au LMS (file d'envoi avec reprises, jamais bloquante). Énoncés xAPI exportables ou envoyés à un LRS (données minimales). `Dockerfile`, `infra/docker-compose.yml` (réseaux public / interne sans Internet / sortie). **Non validé : aucun vrai LMS essayé, Docker non installé sur le serveur d'aperçu (fichiers jamais exécutés).** Seule dépendance de la passerelle, et seulement pour LTI : `cryptography`.
- Le reste du backend démarre en phase 2 (après validation de la perception en phase 0 et du moteur gestuel en phase 1).

## Prévu

| Dossier | Rôle |
|---|---|
| `services/gateway` | seul point exposé : authentification, licences, limites |
| `services/scene-sync` | WebSocket, état des scènes, transfert entre écrans |
| `services/hologram` | relief, profondeur, image→3D (GPU) |
| `services/voice`, `services/orchestrator` | commandes vocales, intentions validées par liste blanche |
| `services/twin` | Digital Twin en lecture seule |
| `services/connecteur-jumeaux` | client d'API vers Jumeaux Numériques (projet séparé : on n'en touche pas le code) |
| `contracts/` | schémas d'événements et OpenAPI, source de vérité dont le frontend génère ses types |
| `infra/` | Docker Compose (réseaux public / interne / données), CI |

Rien ne doit contenir de secret : les valeurs sensibles vivent hors dépôt (`.env`, Docker secrets).
