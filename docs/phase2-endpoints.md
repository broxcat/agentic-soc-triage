# Phase 2 : endpoints et variables `.env` de l'agent LLM

L'agent (Ollama, `qwen3-coder:30b`) orchestre le triage via les API de Wazuh, TheHive et Shuffle. Cette note liste ce dont il a besoin.
Sources : client officiel `thehive4py` 2.1 (chemins TheHive v1), API RBAC du manager Wazuh 4.14.7 (interrogée en direct),
`backend/go-app/main.go` de Shuffle v2.2.1, `/var/ossec/integrations/shuffle.py` du manager.
Les valeurs des secrets ne sont jamais recopiées ici : elles vivent dans `.env` (affichage : `scripts/show-credentials.sh`).

## 1. Variables `.env` utilisées

| Variable | Rôle | Créée par |
|---|---|---|
| `OLLAMA_BASE_URL`, `LLM_MODEL` | LLM local (`qwen3-coder:30b`) | `.env.example` |
| `WAZUH_SVC_USER`, `WAZUH_SVC_PASSWORD` | compte `svc-soar` : jeton JWT de l'API Wazuh (lecture des agents) et lecture de `wazuh-alerts-*` dans l'indexer | `scripts/wazuh-init.sh` |
| `THEHIVE_API_KEY_LLM` | clé d'API du compte de service `svc-llm@soc-poc.local` (type Service, profil `soc-service`, organisation `SOC-PoC`) | `scripts/thehive-init.sh` |
| `THEHIVE_API_KEY_SHUFFLE` | clé du compte `svc-shuffle@soc-poc.local`, utilisée dans les workflows Shuffle | `scripts/thehive-init.sh` |
| `SHUFFLE_API_KEY` | clé d'API de l'admin Shuffle | `scripts/shuffle-init.sh` |
| `THEHIVE_CONTEXT`, `THEHIVE_HTTPS_PORT`, `WAZUH_API_PORT`, `SHUFFLE_HTTPS_PORT` | chemins et ports | `.env.example` |

L'API Wazuh n'a pas de clé : l'agent échange `WAZUH_SVC_USER` et `WAZUH_SVC_PASSWORD` contre un jeton JWT (validité 900 s, `auth_token_exp_timeout`).

## 2. Adresses selon l'emplacement de l'agent

| Cible | Depuis un conteneur sur `soc_backbone` | Depuis l'hôte |
|---|---|---|
| API Wazuh | `https://wazuh.manager:55000` | `https://127.0.0.1:55000` (`-k`, certificat auto-signé) |
| TheHive | `http://thehive:9000/thehive` (HTTP) | `https://localhost:9443/thehive` |
| Shuffle (webhooks, API) | `http://shuffle-backend:5001` | `https://localhost:3443` |
| Indexer Wazuh | non joignable (réseau `wazuh_net` seul, port non publié) | non publié |

Point ouvert : l'indexer n'est ni publié ni sur `soc_backbone` (CLAUDE.md 2.1 et 2.2). L'agent ne peut donc pas lire `wazuh-alerts-*` directement.
Chemin prévu : le manager pousse chaque alerte à Shuffle (webhook, §5), et l'agent la reçoit via Shuffle. Le compte indexer `svc-soar` existe pour
un besoin de lecture ponctuel, mais il demande une décision d'architecture avant tout accès réseau (par exemple un conteneur dans `wazuh_net`).

## 3. API Wazuh (manager) : compte `svc-soar`, rôle `agents_readonly`

| Usage | Requête |
|---|---|
| Jeton | `POST /security/user/authenticate?raw=true` (authentification basique) |
| Lister les agents | `GET /agents?limit=&select=id,name,status,ip,os.name` (`Authorization: Bearer <jeton>`) |
| État global | `GET /agents/summary/status` |
| Un agent | `GET /agents?agents_list=<id>` |

Droits du rôle natif `agents_readonly` : `agent:read` (`agent:id:*`, `agent:group:*`) et `group:read` (`group:id:*`). Vérifié : `/manager/configuration`
renvoie 403 et `/security/users` renvoie une liste vide. Le manager ne sert pas les alertes.

## 4. API TheHive v1 : `Authorization: Bearer <THEHIVE_API_KEY_LLM>` sur `…/thehive/api/v1`

Profil `soc-service` : `manageAlert/create`, `manageAlert/update`, `manageCase/create`, `manageCase/update`, `manageObservable`.
La lecture des entités de l'organisation est implicite. `manageObservable` est une permission unique et inclut la suppression.
Les alertes et cas ne peuvent pas être supprimés (pas de `manageAlert/delete` ni `manageCase/delete`).

| Usage | Requête |
|---|---|
| Identité et permissions | `GET /api/v1/user/current` |
| Créer une alerte | `POST /api/v1/alert` |
| Lire ou mettre à jour une alerte | `GET` ou `PATCH /api/v1/alert/{id}` |
| Créer un cas | `POST /api/v1/case` |
| Lire ou mettre à jour un cas | `GET` ou `PATCH /api/v1/case/{id}` |
| Créer un observable | `POST /api/v1/alert/{alertId}/observable` ou `POST /api/v1/case/{caseId}/observable` |
| Lire ou modifier un observable | `GET` ou `PATCH /api/v1/observable/{id}` |
| Recherche | `POST /api/v1/query` (corps `{"query":[{"_name":"listAlert"}, …]}`) |
| Statut (non versionné) | `GET /api/status` |

## 5. Shuffle

| Usage | Requête |
|---|---|
| Recevoir une alerte (webhook) | `POST http://shuffle-backend:5001/api/v1/hooks/webhook_<ID>` (route `/api/v1/hooks/{key}`, `main.go`) |
| Lister les workflows | `GET /api/v1/workflows` (`Authorization: Bearer <SHUFFLE_API_KEY>`) |
| Exécuter un workflow | `POST /api/v1/workflows/{id}/execute` |
| Résultat d'exécution | `POST /api/v1/streams/results` (`execution_id`, `authorization`) |

### Intégration Wazuh -> Shuffle (CONFIGURÉE le 23/09, option 1 : script personnalisé avec en-tête d'authentification)

L'intégration standard `shuffle` ne peut pas envoyer d'en-tête `Authorization` (en-têtes figés dans `shuffle.py`), alors que le webhook exige
`Authorization: Bearer <SHUFFLE_WEBHOOK_TOKEN>`. Bloc dans `wazuh/config/wazuh_cluster/wazuh_manager.conf` :

```xml
<integration>
  <name>custom-shuffle-auth</name>
  <hook_url>http://shuffle-backend:5001/api/v1/hooks/webhook_29bc9d62-6b95-491e-8a3d-8753ecf1cd93</hook_url>
  <level>8</level>
  <group>soc_ai_agentic</group>   <!-- exactement nos règles 100100-100114 -->
  <alert_format>json</alert_format>
</integration>
```

- Script : `wazuh/config/integrations/custom-shuffle-auth` (wrapper `sh`, copie du wrapper officiel) et `custom-shuffle-auth.py`, montés par `wazuh/docker-compose.yml`
  sur `/wazuh-config-mount/integrations` (copiés sur `/var/ossec/integrations` à la **création** du conteneur).
- Token : variable d'environnement `SHUFFLE_WEBHOOK_TOKEN` du conteneur (compose, depuis `.env`) ; jamais dans `ossec.conf`, jamais journalisé.
- Détails, tests et décisions : `detection/soar/README.md`.

