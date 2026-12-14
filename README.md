# SPATIAL AI — backend

Services de la plateforme SPATIAL AI (Université Numérique Cheikh Hamidou Kane). Dépôt compagnon : `spatial-ai-frontend`.

**Licence : [MIT](LICENSE)** — logiciel libre : chacun peut utiliser, modifier et redistribuer ce code, y compris commercialement.

## État

- **`services/gateway` : service de comptes en service sur l'aperçu** (e-mail + mot de passe). Python standard, aucune dépendance : mots de passe hachés avec scrypt, sessions par cookie HttpOnly / Secure / SameSite=Lax (seule l'empreinte du jeton est stockée), freinage des essais de connexion répétés (5 échecs en 15 minutes par e-mail et par adresse, réglable), aucun e-mail envoyé. Tests : `cd services/gateway && python3 -m unittest`. Réglages (variables d'environnement) : `GATEWAY_MIN_PASSWORD` (8), `GATEWAY_SESSION_DAYS` (14), `GATEWAY_MAX_FAILURES` (5), `GATEWAY_FAILURE_WINDOW_S` (900). Service systemd : `infra/spatial-ai-gateway.service`. API : `POST /api/auth/register|login|logout`, `GET /api/auth/me`.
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
