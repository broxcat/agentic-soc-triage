# SOAR : chaîne Shuffle -> TheHive (étape A durcie, Wazuh NON branché)

Objectif : prouver et fiabiliser la création d'une alerte TheHive par un webhook Shuffle, puis la relier à Wazuh. **Étape A** (ci-dessous) : Wazuh non branché. **Étape B** (fin du document) : intégration Wazuh, `ossec.conf` modifié.

## Comment Shuffle est piloté
**Entièrement par son API, de façon reproductible : aucune étape manuelle dans l'interface** (qui ne sert qu'à visualiser les exécutions).
- `shuffle_workflow.py deploy` : crée ou met à jour le workflow (idempotent, identifiants conservés : l'URL du webhook ne change pas), applique l'authentification, affiche les URL.
- `shuffle_workflow.py test` : batterie (sans token, mauvais token, token valide, doublon).
- `shuffle_workflow.py trigger [--no-token|--bad-token] [--id <id d'alerte Wazuh>]` et `results <execution_id>`.
- Accès : `https://localhost:3443` (frontend Shuffle, certificat auto-signé). Clés lues dans `.env` à l'exécution : `SHUFFLE_API_KEY`, `THEHIVE_API_KEY_SHUFFLE`, `SHUFFLE_WEBHOOK_TOKEN`
  (ce dernier est généré au premier `deploy`, ajouté à `.env` ; placeholder dans `.env.example`). **Aucune valeur de secret dans le dépôt** (vérifié fichier par fichier).
- **La clé TheHive et le token du webhook sont écrits dans la définition du workflow, donc stockés par Shuffle** (sa base OpenSearch), jamais dans ce dépôt.
- `wazuh-to-thehive-test.workflow.json` : export nettoyé (secrets remplacés par des marqueurs). `sample-wazuh-payload.json` : payload réel produit par `shuffle.py` (voir plus bas).
- `cleanup-test-alerts.sh` : suppression des alertes de test (voir « Nettoyage »).

## Workflow
`Webhook` (authentifié) -> `thehive_create_alert` -> **une** des trois issues, choisie d'après le **code HTTP de TheHive** :

| Condition sur la réponse de TheHive | Nœud exécuté | Signification |
|---|---|---|
| `status` = 201 | `outcome_created` | alerte créée (`alert_id`, `sourceRef`) |
| `status` = 400 **et** `body.message` contient « already exists » | `outcome_duplicate` | doublon = cas connu (déduplication), pas une erreur |
| tout autre cas (`status` != 201 **et** pas « already exists ») | `outcome_error` | échec réel ; lève une exception explicite |

- `thehive_create_alert` : app `http` 1.4.0, `POST http://thehive:9000/thehive/api/v1/alert` (URL interne `soc_backbone`, HTTP ; pas l'URL externe 9443, cf. docs/upstream-notes.md §13),
  `Authorization: Bearer <THEHIVE_API_KEY_SHUFFLE>` (compte `svc-shuffle`, org SOC-PoC). **Pas d'app TheHive** dans le catalogue (7 apps) ni dans `Shuffle/python-apps`.
- **Limite à connaître** : Shuffle **ne marque pas le run en échec** quand `outcome_error` lève une exception : l'exception est renvoyée comme résultat (`{"success": false, "message": "Exception: …"}`) et le run reste `FINISHED`.
  **Le signal fiable est donc le nœud de sortie exécuté** (`outcome_created` / `outcome_duplicate` / `outcome_error`), pas le statut du run. Par ailleurs, l'app `http` renvoie `SUCCESS` même sur un HTTP 4xx : le statut de l'action `thehive_create_alert` ne prouve rien non plus.
- Chemin d'erreur prouvé en cassant volontairement l'URL (`…/alertx`) : TheHive répond 404, seul `outcome_error` s'exécute ; workflow restauré ensuite.

## Authentification du webhook
- En-tête **`Authorization: Bearer <SHUFFLE_WEBHOOK_TOKEN>`**, configuré dans le paramètre `auth_headers` du trigger (format `NOM=VALEUR`, ici `Authorization=Bearer <token>`).
- Elle est appliquée **par la plateforme Shuffle** (`CheckHookAuth`), **avant** toute exécution : une requête sans le bon en-tête reçoit **HTTP 401 `Bad authentication headers`** et **aucun run n'est créé**.
  Un workflow ne peut pas faire ce contrôle lui-même : Shuffle ne lui transmet que le **corps** de la requête (`$exec`), pas les en-têtes.
- **Conséquence pour l'étape B** : le script d'intégration fourni avec Wazuh (`/var/ossec/integrations/shuffle.py`) envoie des en-têtes **figés** (`content-type`, `Accept-Charset`) : **il ne peut pas envoyer `Authorization`**.
  Avec le webhook authentifié, l'intégration Wazuh standard serait rejetée en 401. Options qui étaient à trancher avant l'étape B (**option 1 retenue** par l'utilisateur, voir « Étape B ») : (1) une intégration personnalisée `custom-…` (script fourni par nous, qui ajoute l'en-tête) ;
  (2) accepter un webhook non authentifié au niveau HTTP et faire porter le token dans le corps (`<options>` de l'intégration, contrôlé par une condition du workflow), moins fort (pas de rejet HTTP, un run est créé) ;
  (3) ne pas exposer le webhook : n'utiliser que l'URL interne `http://shuffle-backend:5001/…` (réseau `soc_backbone`) et compter sur DOCKER-USER.
- Webhook : depuis l'hôte `POST https://localhost:3443/api/v1/hooks/webhook_<id>` ; depuis un conteneur de `soc_backbone` `POST http://shuffle-backend:5001/api/v1/hooks/webhook_<id>`
  (workflow `43f21170-68ab-4067-96ab-fd8ab9be480b`, trigger `29bc9d62-6b95-491e-8a3d-8753ecf1cd93`).

## `sourceRef` : unique et stable, dérivé de l'identifiant de l'alerte Wazuh
- **Champ retenu : `id` de l'alerte Wazuh**, envoyé au niveau racine du payload par `shuffle.py` (`'id': alert['id']`, identique à `all_fields.id`) : format `<epoch>.<compteur>`, par exemple `1790190911.1878944`.
- Dans le workflow : **`sourceRef` = `wazuh-$exec.id`** (donc `wazuh-1790190911.1878944`). Un horodatage n'est plus utilisé.
- **Stable** : la même alerte renvoyée (nouvel essai) donne le même `sourceRef`, donc TheHive la déduplique (400 « already exists » -> `outcome_duplicate`, aucune alerte en double). **Unique** : `id` est propre à chaque alerte du manager.
- Limites : unicité valable pour **un** manager (avec plusieurs managers, préfixer par le nom du manager) ; TheHive déduplique sur le triplet (`type`, `source`, `sourceRef`) au sein de l'organisation.
- Le payload réel de `shuffle.py` (fonction `generate_msg`, appliquée à une vraie alerte 100110) contient : `severity` (1 si niveau <= 4, 2 si 5-7, 3 sinon), `pretext` (`WAZUH Alert`), `title` (description de la règle), `text` (`full_log`), `rule_id`, `timestamp`, `id`, `all_fields` (l'alerte complète).
  Exemple : `sample-wazuh-payload.json` (`id` `1790190911.1878944`, `rule_id` `100110`).
- À l'étape A ces champs étaient en dur ; **depuis l'étape B**, `title`, `severity` et la description viennent du payload (`$exec.*`), et `type`/`source` valent `wazuh-alert`/`wazuh`.

## Résultats des tests (23/09/2026)
| # | Requête | Réponse webhook | Run Shuffle et issue | TheHive |
|---|---|---|---|---|
| 1 | sans token | **401** `Bad authentication headers` | aucun run | rien |
| 2 | mauvais token | **401** `Bad authentication headers` | aucun run | rien |
| 3 | token valide, `id` `1790193718.1878944` | **200** | `FINISHED`, `outcome_created` | **201**, alerte `~40968352`, `sourceRef` `wazuh-1790193718.1878944` |
| 4 | même `id` renvoyé | **200** | `FINISHED`, `outcome_duplicate` (run `fbe2691d-5224-4112-abc9-eaa4394cd04f`) | **400** « Alert shuffle-test:shuffle:wazuh-1790193718.1878944 already exists in organisation SOC-PoC » |
| 5 | URL TheHive cassée (test) | **200** | `FINISHED`, `outcome_error` seul, résultat `success: false` | 404 |
| 6 | même `id` après restauration | **200** | `FINISHED`, `outcome_duplicate` (run `d00e453e-9abc-4d78-aa3b-d36c5c31896b`) | 400 |

## Nettoyage des alertes de test
Trois alertes de test restent dans TheHive : `~81924232`, `~81928328`, `~40968352` (type `shuffle-test`). **Aucun compte existant ne peut les supprimer** : les comptes de service (`soc-service`) et l'admin de plateforme n'ont pas `manageAlert/delete`.
Seuls les profils **`org-admin`** et **`analyst`** l'ont (vérifié : `listProfile`). Routes vérifiées (refus 403 `manageAlert/delete`, donc elles existent) : `DELETE /api/v1/alert/{alertId}` et `POST /api/v1/alert/delete/_bulk` (`{"ids":[…]}`).

1. Créer dans TheHive (interface d'administration) un utilisateur de l'organisation SOC-PoC au profil `org-admin`, et générer sa clé d'API.
2. `THEHIVE_DELETE_API_KEY=<sa clé> detection/soar/cleanup-test-alerts.sh` : liste les alertes `shuffle-test` (simulation) ; ajouter `--yes` pour les supprimer (suppression en masse).
Le chemin de suppression avec succès n'est **pas testé** (aucun compte autorisé) ; la simulation liste bien les 3 alertes.

---

# Étape B : intégration Wazuh -> Shuffle avec en-tête d'authentification (option 1)

## Ce qui a été mis en place
| Élément | Emplacement | Rôle |
|---|---|---|
| Wrapper `custom-shuffle-auth` | `wazuh/config/integrations/` | copie exacte du wrapper `sh` officiel (lance le Python de Wazuh sur `custom-shuffle-auth.py`) |
| Script `custom-shuffle-auth.py` | idem | reprend le message de `shuffle.py` et **ajoute `Authorization: Bearer <token>`** ; 3 essais sur erreur réseau ou 5xx (jamais sur 4xx) ; journal `integrations.log` sans le token ; **sans token, aucune requête** |
| Bloc `<integration>` | `wazuh/config/wazuh_cluster/wazuh_manager.conf` | `name custom-shuffle-auth`, `hook_url` = URL interne du webhook, `level 8`, `group soc_ai_agentic`, `alert_format json` |
| Montage du dossier et variable `SHUFFLE_WEBHOOK_TOKEN` | `wazuh/docker-compose.yml` (service `wazuh.manager`) | copie sur `/var/ossec/integrations` à la création du conteneur ; token depuis `.env` par l'environnement du conteneur (`with-contenv` : les démons le reçoivent) |

Deux lignes ajoutées au compose de phase 1 (variable d'environnement et montage), sur le modèle des montages existants. Déploiement d'une modification : `docker compose up -d --force-recreate --wait wazuh.manager` (un `restart` ne recopie rien).

## Seuil : `level 8` + `group soc_ai_agentic`
Mesuré dans l'index (1 349 alertes de niveau >= 3) : **un seuil par niveau seul (>= 8) enverrait 168 alertes**, dominées par des règles natives bavardes (92205 x56, 92213 x45, 91822 x22, 92043 x11...).
Le filtre de groupe `soc_ai_agentic` (posé sur nos 15 règles) est donc indispensable ; `level 8` en est le plancher naturel : c'est le niveau minimal de nos règles (100110 « menace contenue » et 100113 « ASR bloqué »).
- Relever à **10** ne plus envoyer que les détections et les menaces non contenues (retire 100110 et 100113).
- Non envoyées, volontairement (hors groupe) : natives 62123 (Defender détection, niv. 12) et 60154 (ajout à Administrators, niv. 12). Un second bloc `<integration>` avec `<rule_id>` pourrait les ajouter si nécessaire.
- Volume réel de nos règles à ce jour : très faible (1 alerte 100110 dans l'index), il dépendra des rejeux de l'étape 5.

## Le workflow construit maintenant l'alerte à partir du payload Wazuh
`title` <- `$exec.title` ; `severity` <- `$exec.severity` (1 si niveau <= 4, 2 si 5-7, 3 sinon : calculé par le script) ; `type` `wazuh-alert`, `source` `wazuh` ; `sourceRef` = `wazuh-$exec.id` ;
`description` = « Alerte Wazuh <id> : règle <rule_id> (niveau <niveau>) sur l'agent <nom> (horodatage <timestamp>) ».
- **Piège Shuffle** : une variable suivie d'un point (`$exec.timestamp.`) est lue comme un chemin de champ et remplacée par **tout** le payload, ce qui casse le JSON du corps (constaté). Ne jamais mettre de point juste après une variable.
- Le titre est inséré tel quel dans un corps JSON : le script **remplace les guillemets et supprime les caractères de contrôle** du titre avant l'envoi. Les backslashes (chemins Windows) passent sans problème (testé avec le titre EICAR).

## Tests (23/09/2026, script lancé sous l'utilisateur `wazuh`, comme `integratord`)
| Test | Résultat |
|---|---|
| Vraie alerte 100110 (id `1790190911.1878944`), token de l'environnement | code 0 ; `integrations.log` : « envoyée : HTTP 200 » ; run Shuffle `7f40679e-…` `FINISHED`, `outcome_created` ; alerte TheHive **`~40964176`**, `sourceRef` `wazuh-1790190911.1878944`, titre EICAR, sévérité 3 (HIGH) |
| Sans `SHUFFLE_WEBHOOK_TOKEN` | code 3, « aucune requête envoyée » |
| Mauvais token | HTTP 401, un seul essai, code 8 |
| Erreur réseau (port fermé) | 3 essais (attentes 2 s puis 4 s), « ÉCHEC … non transmise », code 8 |
`integratord` démarré (« Enabling integration for: 'custom-shuffle-auth' »), configuration validée au préalable dans le bac à sable (`analysisd -t`, `integratord -t`).

## Déclenchement automatique par `integratord` : PROUVÉ (23/09, 20:18-20:19Z)
Deux détections réelles (ART T1685 #26, `Add-MpPreference -ExclusionPath`) ont produit deux alertes **100104** (niveau 13) ; `wazuh-integratord` a appelé lui-même `custom-shuffle-auth` (aucun envoi manuel) :

| Alerte Wazuh (`id`) | `integrations.log` | Run Shuffle | Alerte TheHive |
|---|---|---|---|
| `1790194720.1913771` (20:18:40) | « envoyée : HTTP 200 » | `a5dc3e23-…` `FINISHED`, `outcome_created` | `~40964336`, `sourceRef` `wazuh-1790194720.1913771`, sévérité HIGH |
| `1790194766.2313754` (20:19:26) | « envoyée : HTTP 200 » | `e9508291-…` `FINISHED`, `outcome_created` | `~81940616`, `sourceRef` `wazuh-1790194766.2313754`, sévérité HIGH |

Cela prouve aussi que `SHUFFLE_WEBHOOK_TOKEN` est bien transmis à `integratord` (l'environnement du démon n'est pas lisible directement, mais le token authentifié a fonctionné).
Chaque détection est une alerte distincte (ids Wazuh différents) : pas de déduplication entre deux détections, seulement entre deux envois de la **même** alerte.

Points d'amélioration relevés (cosmétiques, non traités) : le titre reprend la description de la règle, donc la ligne de commande complète, avec `&amp;` (encodage des champs Wazuh) et les guillemets remplacés par des apostrophes ; une désencodage HTML dans `clean_title` améliorerait la lisibilité (à déployer avec la prochaine recréation du manager).

Alertes de test conservées dans TheHive : `~81924232`, `~81928328`, `~40968352`, `~24616` (nettoyables, cf. plus haut). **Vraies alertes Wazuh à garder** : `~40964176` (EICAR, 100110), `~40964336` et `~81940616` (100104).
