> Guide technique détaillé (FR). Présentation du projet : [README-fr.md](../README-fr.md) · [README-en.md](../README-en.md).

# SOC AI Agentic — Phase 1 : infrastructure

PoC de triage d'alertes SOC : Wazuh (single-node), TheHive 5 (profil `testing`, sans Cortex) et Shuffle SOAR, en Docker Compose.
Aucune intégration LLM dans cette phase. Références : `CLAUDE.md` (règles), `docs/upstream-notes.md` (versions, décisions, dette technique).

## Lancement

### Prérequis
Ubuntu 24.04, Docker Compose v5, `openssl`, `python3`, `git`, environ 16 Go de RAM libres (les limites cumulées font environ 14,3 Go), accès Internet
au premier démarrage (tirage des images, et construction d'images d'apps par le backend Shuffle, environ 7 minutes).
`sudo` n'est requis que par `bootstrap.sh` (fichier `/etc/sysctl.d/99-soc.conf`).

### 1. Préparation (une fois)
```bash
./scripts/bootstrap.sh     # clone les dépôts upstream (Wazuh v4.14.7, TheHive/StrangeBee main, Shuffle v2.2.1),
                           # règle vm.max_map_count, crée le réseau soc_backbone
./scripts/gen-secrets.sh   # crée .env depuis .env.example (secrets aléatoires) et rend les fichiers de config avec secrets
# Éditer .env : SOC_AGENT_BIND_IP = IP LAN de l'hôte (obligatoire)
./scripts/gen-certs.sh     # certificats Wazuh (outil officiel) et TheHive/Shuffle (openssl, RSA 4096, 825 jours,
                           # SAN localhost, 127.0.0.1 et SOC_AGENT_BIND_IP), avec permissions et UID par service
./scripts/preflight.sh     # doit afficher « tous les contrôles sont OK »
```
`gen-secrets.sh` et `gen-certs.sh` sont idempotents : ils ne modifient jamais un secret existant, et `gen-certs.sh` régénère un certificat
si l'IP LAN manque dans son SAN. Ne relancez `preflight.sh` qu'avant le premier démarrage : ensuite, les ports du projet sont légitimement occupés.

### 2. Démarrage, stack par stack
Attendre que chaque stack soit `healthy` avant la suivante (`--wait` bloque jusque-là et échoue sinon) :
```bash
docker compose pull
docker compose up -d --wait wazuh.indexer wazuh.manager wazuh.dashboard                      # 1. Wazuh (environ 1 min)
docker compose up -d --wait thehive-cassandra thehive-elasticsearch thehive thehive-nginx    # 2. TheHive (environ 1 à 2 min)
docker compose up -d --wait shuffle-opensearch shuffle-backend shuffle-orborus shuffle-frontend   # 3. Shuffle
```
Le premier démarrage du backend Shuffle prend environ 7 minutes (construction d'images d'apps ; `start_period` de 480 s).
Wazuh n'exige aucune initialisation manuelle de la sécurité de l'indexer en v4.14.7 : l'index de sécurité est créé au premier
démarrage à partir de `wazuh/config/wazuh_indexer/internal_users.yml`.

### 3. Compte Shuffle et clé d'API
```bash
./scripts/shuffle-init.sh   # crée l'admin (SHUFFLE_ADMIN_USER / SHUFFLE_ADMIN_PASSWORD) par l'API et range SHUFFLE_API_KEY dans .env
```

### 4. Vérification
```bash
./scripts/healthcheck.sh    # tableau conteneur | état | health | uptime | mémoire ; code 1 si un conteneur n'est pas healthy
docker compose ps
```
Le script vérifie aussi qu'aucun conteneur `tenzir` n'existe et qu'aucun conteneur hors compose ne publie de port.

### 5. Accès
`./scripts/show-credentials.sh` affiche URL et identifiants (uniquement dans un terminal, il refuse toute redirection).

| Service | Liaison hôte | Note |
|---|---|---|
| Wazuh Dashboard | `${SOC_WEB_BIND_IP}:8443` (0.0.0.0) | HTTPS, certificat auto-signé |
| Wazuh API | `${SOC_API_BIND_IP}:55000` (127.0.0.1) | jamais exposée au LAN |
| Wazuh agents / enrôlement | `${SOC_AGENT_BIND_IP}:1514` et `:1515` | TCP |
| TheHive | `${SOC_WEB_BIND_IP}:9443`, chemin `/thehive/` | via nginx |
| Shuffle | `${SOC_WEB_BIND_IP}:3443` | HTTPS |

Aucun autre port n'est publié. Docker contourne UFW : les liaisons sont contrôlées dans les compose, pas par le pare-feu.
`0.0.0.0` n'est autorisé que pour les 3 ports web.

### Points d'attention
- **Licence TheHive** : essai Platinum de 14 jours à partir du premier démarrage réussi (2026-09-21 22:14 CEST, voir `docs/upstream-notes.md` §12).
  Sans licence Community ensuite (2 utilisateurs, 1 organisation), l'interface passe en lecture seule.
- **Réseau des apps Shuffle** : mode non-swarm. Les workers et les apps partagent l'espace réseau d'orborus, donc `shuffle_net` et
  `soc_backbone` (vérifié par test, voir `docs/upstream-notes.md`). Le repli Swarm est décrit au §10 de la même note.
- **Nettoyage Shuffle** : `CLEANUP=true` (orborus supprime les conteneurs `worker-*` et `http_*` terminés).
- **Pipelines Shuffle désactivés** (`SHUFFLE_SKIP_PIPELINES=true`) : sinon orborus crée un conteneur `tenzir-node` publiant des ports sur 0.0.0.0.
- **Socket Docker** monté dans `shuffle-backend` et `shuffle-orborus` : risque accepté pour le lab.

## Post-installation (étape 5)

```bash
./scripts/thehive-init.sh    # admin TheHive (mot de passe par défaut remplacé), organisation SOC-PoC, profil soc-service,
                             # comptes de service svc-shuffle et svc-llm (type Service) et leurs clés d'API
./scripts/wazuh-init.sh      # compte svc-soar : API (rôle agents_readonly) et indexer (lecture de wazuh-alerts-*)
./scripts/connectivity-test.sh   # DNS, API Wazuh (jeton), TheHive v1 (clés), wazuh.manager -> backend Shuffle : OK/KO + code HTTP
./scripts/show-credentials.sh    # à lancer par vous, dans un terminal : URL et identifiants
```

### Identifiants (par référence à `.env`)
| Accès | Variables `.env` | Note |
|---|---|---|
| Wazuh Dashboard (`https://localhost:8443`) | `INDEXER_USERNAME`, `INDEXER_PASSWORD` | admin de l'indexer |
| Wazuh API (`https://127.0.0.1:55000`) | `API_USERNAME` (`wazuh-wui`), `API_PASSWORD` | administrateur |
| Wazuh compte de service | `WAZUH_SVC_USER` (`svc-soar`), `WAZUH_SVC_PASSWORD` | lecture seule |
| TheHive (`https://localhost:9443/thehive/`) | `THEHIVE_ADMIN_USER`, `THEHIVE_ADMIN_PASSWORD` | les identifiants par défaut de StrangeBee (`admin@thehive.local` / `secret`) sont **remplacés** ; organisation `SOC-PoC` |
| TheHive comptes de service | `THEHIVE_API_KEY_SHUFFLE`, `THEHIVE_API_KEY_LLM` | `svc-shuffle@soc-poc.local`, `svc-llm@soc-poc.local`, clé d'API uniquement |
| Shuffle (`https://localhost:3443`) | `SHUFFLE_ADMIN_USER`, `SHUFFLE_ADMIN_PASSWORD`, `SHUFFLE_API_KEY` | compte créé par `shuffle-init.sh` |

### Fin de l'essai TheHive : 2026-10-05
L'essai Platinum de 14 jours a démarré le 2026-09-21 à 22:14 CEST. À partir du **2026-10-05**, sans licence Community, TheHive passe en lecture seule.
Demander la licence sur le portail StrangeBee avant cette date (Community : 2 utilisateurs, 1 organisation). Les comptes de service sont de type
`Service` : d'après la documentation, seuls les comptes `Normal` déverrouillés comptent dans la limite (à vérifier après l'échéance).

### Enrôler un agent Wazuh distant
Depuis le 22/09, l'enrôlement exige le mot de passe partagé `WAZUH_ENROLLMENT_PASSWORD` (`<use_password>yes</use_password>`,
écrit dans `/var/ossec/etc/authd.pass` par `scripts/wazuh-init.sh`). Sur la machine distante (Linux Debian/Ubuntu), avec le
dépôt Wazuh 4.x configuré, et **la même version que le manager (4.14.7)** :
```bash
sudo WAZUH_MANAGER="192.168.0.117" WAZUH_REGISTRATION_SERVER="192.168.0.117" \
     WAZUH_REGISTRATION_PASSWORD="<valeur de WAZUH_ENROLLMENT_PASSWORD>" \
     apt-get install -y wazuh-agent=4.14.7-1
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
```
L'agent s'enrôle sur `192.168.0.117:1515` (TLS, avec mot de passe) puis remonte ses événements sur `192.168.0.117:1514/tcp`.
Vérification côté serveur : `GET /agents` de l'API Wazuh, ou le dashboard (Agents).
Sans le mot de passe (ou avec un mot de passe erroné), `authd` refuse l'enrôlement — vérifié le 22/09 avec l'outil officiel
`agent-auth` (image `wazuh/wazuh-agent:4.14.7`) depuis un conteneur jetable sur `soc_backbone` :
sans mot de passe → `ERROR: Invalid password. Unable to add agent (from manager)` ; avec le bon mot de passe → `Valid key received`.
Le mot de passe protège l'enrôlement, pas l'accès réseau au port : combinez-le avec la restriction ci-dessous.

### Restriction des ports web (8443, 9443, 3443) au LAN et à Tailscale — appliqué le 22/09

`SOC_WEB_BIND_IP=0.0.0.0` (décision assumée) rend ces 3 ports joignables depuis toute interface de l'hôte.
**UFW ne filtre pas les ports publiés par Docker** (les règles DNAT s'appliquent avant que le paquet n'atteigne UFW).
Le filtrage réel se fait via `scripts/apply-docker-user-fw.sh`, dans la chaîne `DOCKER-USER` :

```bash
sudo bash scripts/apply-docker-user-fw.sh
sudo iptables -L DOCKER-USER -n -v --line-numbers   # vérifier l'ordre : ACCEPT LAN, ACCEPT Tailscale, puis DROP
```

**Point non évident n°1** : `DOCKER-USER` évalue le paquet **après** la traduction du port publié vers le port
interne du conteneur (DNAT en amont, dans `nat/PREROUTING`). Filtrer sur 8443/9443/3443 ne fonctionne donc pas —
il faut filtrer sur les ports **internes** : `5601` (wazuh.dashboard) et `443` (thehive-nginx et shuffle-frontend).

**Point non évident n°2, avec incident réel** : une première version filtrait sur ces ports internes sans
restreindre la destination. `DOCKER-USER` voit aussi le trafic **sortant** des conteneurs vers Internet (majoritairement
en 443). Résultat le 22/09 entre 19:33 et 19:49 CEST : `shuffle-backend` n'a plus pu joindre
`raw.githubusercontent.com` (`i/o timeout`) et un `docker build` interne à Shuffle a échoué — confirmé dans ses logs.
Corrigé en filtrant en plus sur l'**IP de destination** (celle du conteneur ciblé, résolue dynamiquement par le
script à chaque exécution, car elle change si le conteneur est recréé). Le trafic sortant a pour destination un
site externe, jamais l'IP d'un de nos 3 conteneurs : il ne peut plus matcher ces règles. Revérifié après correction :
sortant OK depuis un conteneur jetable, `wazuh.manager` et `shuffle-backend` (dont `raw.githubusercontent.com`).

**Point non évident n°3** : thehive-nginx et shuffle-frontend partagent le port interne 443. Un premier nettoyage des
IP obsolètes (après recréation d'un conteneur), scopé uniquement par port, a supprimé à tort les règles de
thehive-nginx en les prenant pour une ancienne IP de shuffle-frontend. Corrigé : les IP actuelles des 3 services sont
résolues d'abord, une règle n'est considérée obsolète que si sa destination ne correspond plus à AUCUNE des 3.

**Point non évident n°4 (portée)** : cette machine héberge d'autres projets Docker (ex. `hunthethreat`). Chaque règle
ajoutée porte `-m comment --comment "soc-ai-agentic:<conteneur>"` ; le nettoyage des IP obsolètes ne lit **que** les
règles portant ce commentaire, jamais une règle d'un autre projet même sur le même port. Vérifié le 22/09 : une
fausse règle « d'un autre projet » (même port, sans notre tag) injectée manuellement survit intacte après une
exécution du script.

Sources autorisées : `192.168.0.0/24` (LAN) et `100.64.0.0/10` (plage CGNAT de Tailscale).

#### IP dynamiques : la fragilité principale de cette approche

Les règles ciblent l'IP **actuelle** de chaque conteneur sur son réseau Docker. Si un conteneur est recréé
(`docker compose up -d --force-recreate`, mise à jour d'image, etc.), Docker peut lui attribuer une IP différente,
ce qui périme les règles jusqu'à réapplication. Deux filets, à jour depuis le 22/09 :

1. **Réapplication automatique** : `scripts/watch-docker-user-fw.sh`, sous l'unité systemd
   `soc-ai-agentic-docker-user-fw-watch.service` (processus long, `docker events --filter event=start` sur les 3
   conteneurs surveillés). Vérifié en conditions réelles : `docker compose up -d --force-recreate --no-deps
   thehive-nginx` déclenche la réapplication automatique en moins de 3 secondes (journal `journalctl -u
   soc-ai-agentic-docker-user-fw-watch.service`).
2. **Détection dans `scripts/healthcheck.sh`** (nécessite `sudo` pour ce contrôle précis ; sans `sudo`, il est
   signalé comme non vérifié, pas en échec) : compare l'IP actuelle de chacun des 3 services à celle présente dans
   les règles `DOCKER-USER`, et avertit explicitement en cas d'écart.

**Malgré tout, si vous lancez `docker compose up -d` manuellement sans passer par ces filets** (ex. le watcher est
arrêté), relancez `sudo bash scripts/apply-docker-user-fw.sh` derrière.

Persistance : unité systemd `soc-ai-agentic-docker-user-fw.service` (`After=docker.service`, `PartOf=docker.service`),
activée (`systemctl enable`). `PartOf=` propage aussi les redémarrages de `docker.service` à cette unité (donc un
`systemctl restart docker` devrait la relancer automatiquement), mais ce n'est **pas vérifié en conditions réelles** :
la commande redémarre le démon Docker entier, donc tous les conteneurs de la machine, y compris ceux d'autres projets
(`hunthethreat` notamment) — trop disruptif pour l'exécuter sans autorisation explicite. Vérifié à la place, sans
toucher au démon : vidage de `DOCKER-USER` (simulation de l'état après un `reboot`, où les règles `iptables` ne
survivent jamais) puis `systemctl start` du service — les 9 règles sont reconstruites, dans le bon ordre (ACCEPT
LAN, ACCEPT Tailscale, DROP, par service). Une seconde exécution du script ne duplique rien (`[=] déjà présente`
sur les 9 règles).

**Après un vrai redémarrage de la machine**, vérifiez que tout s'est bien remis en place :
```bash
sudo systemctl status soc-ai-agentic-docker-user-fw.service soc-ai-agentic-docker-user-fw-watch.service
sudo iptables -L DOCKER-USER -n -v --line-numbers   # 9 règles attendues, ACCEPT avant DROP, par service
sudo bash scripts/healthcheck.sh                    # les 3 contrôles "règles DOCKER-USER à jour" doivent être OK
bash scripts/connectivity-test.sh                   # inclut le test de non-régression du trafic sortant
```

Vérifié le 22/09 (après correction) : une source hors des deux plages autorisées (conteneur jetable sur un autre
réseau du projet) obtient un timeout (`HTTP 000`) sur les **3** ports testés (8443, 9443, 3443) ; le compteur `DROP`
de chacun des 3 services progresse exactement de 5 paquets (300 octets), un par tentative. L'hôte lui-même et un test
direct sur `192.168.0.117` restent fonctionnels (302/302/200) : le trafic local à l'hôte ne traverse pas
`FORWARD`/`DOCKER-USER` (comportement noyau normal), donc n'est jamais affecté par cette règle.
**Non vérifié : le test positif depuis une vraie machine du LAN** (compteurs `ACCEPT` toujours à 0 — aucun second
hôte physique disponible pour ce test ; seule la structure symétrique des règles et le test négatif documentent
sa validité).

**Non-régression du trafic sortant** : `scripts/connectivity-test.sh` inclut désormais un appel HTTPS sortant depuis
`wazuh.manager` et `shuffle-backend` vers `https://github.com/` (la cible qui avait échoué pendant l'incident). En
cas d'échec, le message pointe explicitement vers `DOCKER-USER` comme cause probable et vers `docs/upstream-notes.md`
§19.

#### 1514/1515 (agents Wazuh) : filtrage `DOCKER-USER` appliqué le 23/09

Même mécanisme et mêmes conventions que ci-dessus (`scripts/apply-docker-user-fw.sh`, tag `-m comment
--comment "soc-ai-agentic:wazuh.manager"`, IP résolue dynamiquement, ACCEPT LAN puis ACCEPT Tailscale puis DROP).
Ici, exceptionnellement, host et port interne coïncident (1514→1514, 1515→1515, sans traduction DNAT) : pas le
piège rencontré pour les ports web. `wazuh.manager` est sur **deux** réseaux Docker (`wazuh_net` et `soc_backbone`) ;
le DNAT de ses ports agents cible son IP sur `soc_backbone` — c'est celle-ci que le script résout et filtre.

**Testé explicitement (leçon de l'incident du 22/09, §19)** : sortant de `wazuh.manager` vers `https://github.com/`
toujours OK (HTTP 200) après application. Entrant hôte/LAN sur les 3 ports web toujours OK ; l'un des tests
(`8443` depuis l'hôte) a même traversé `DOCKER-USER` et matché la règle **ACCEPT** (41 paquets) — première preuve
positive directe du chemin ACCEPT (pas seulement du DROP).

Réapplication automatique : `wazuh.manager` est désormais aussi surveillé par
`soc-ai-agentic-docker-user-fw-watch.service` (voir « IP dynamiques » ci-dessus), et par le contrôle de cohérence
dans `scripts/healthcheck.sh`.

**Défense en profondeur, UFW** (conservé, limite documentée : Docker contourne UFW pour ses ports publiés, ces
règles ne sont donc pas le mécanisme de protection réel, `DOCKER-USER` ci-dessus l'est) :
```bash
sudo ufw allow from 192.168.0.0/24 to any port 1514 proto tcp
sudo ufw allow from 192.168.0.0/24 to any port 1515 proto tcp
```
**État constaté le 23/09** : UFW est globalement `inactive` sur cet hôte (`sudo ufw status`). Ces règles n'ont donc
aucun effet tant qu'UFW n'est pas activé (`sudo ufw enable`) — non fait, changement d'état global de l'hôte qui
sort du périmètre de ce projet et affecterait tout le trafic de la machine, à décider séparément.

### Redémarrage de la machine : réconciliation automatique (course DHCP / Docker)
**Défaut constaté les 23 et 24/09** : au boot, Docker démarre `wazuh.manager` avant que le DHCP ait attribué l'adresse LAN (`SOC_AGENT_BIND_IP`) ; le bind du port 1514 échoue
(`cannot assign requested address`), le conteneur reste **arrêté** (`restart: unless-stopped` ne relance pas un démarrage échoué), puis un démarrage manuel le laisse attaché à `wazuh_net` **seulement**
(sans `soc_backbone`) : agent déconnecté, intégration Wazuh -> Shuffle inopérante. `docker.service` a pourtant déjà `After=network-online.target` : « online » est atteint avant l'attribution DHCP.

- `scripts/boot-reconcile.sh` : attend l'adresse `SOC_AGENT_BIND_IP` (ports agents toujours publiés sur cette IP, **jamais** sur `0.0.0.0`), lance `docker compose up -d`, **recrée tout service dont un réseau déclaré manque**
  (`scripts/network_drift.py`), réapplique DOCKER-USER et exécute `healthcheck.sh`. `--check` n'agit pas. Un conteneur arrêté à la main est redémarré (effet voulu de `up -d`).
- Unité `soc-ai-agentic-compose-up.service` (après `docker.service`, `network-online.target` et l'unité DOCKER-USER ; `PartOf=docker.service`, donc rejouée après un redémarrage de Docker) : `scripts/install-boot-reconcile.sh` (simulation par défaut, `--apply`, `--uninstall`).
- `scripts/healthcheck.sh` : contrôle explicite « `wazuh.manager` rattaché à `soc_backbone` ET `wazuh_net` » + résumé « rattachement réseau conforme au compose » pour les 11 conteneurs.
- Tests sans redémarrer (24/09) : adresse absente (attente puis échec propre, aucun conteneur touché) ; manager déconnecté de `soc_backbone` + `shuffle-frontend` arrêté (détectés, réparés) ; branche de réparation isolée (`RECONCILE_SKIP_UP=1`, test uniquement).
  Limite : le vrai boot n'a pas été rejoué (pas de reboot).

### Ollama pour l'agent de triage (phase 2B) : pont vers `soc_backbone`
Ollama tourne sur l'hôte (GPU) et n'écoute que sur `127.0.0.1:11434`. Pont installé le 24/09 par `triage-agent/host/install-ollama-bridge.sh` : `ollama-bridge.socket` sur la passerelle de `soc_backbone`
(`172.18.0.1:11434`, `FreeBind`), `ollama-bridge.service` (`systemd-socket-proxyd`, durci), `ollama-bridge-fw.service` (règle `INPUT` : seul `172.18.0.0/16` y accède ; sans elle `wazuh_net`, `shuffle_net`, le bridge par défaut
et les autres projets Docker de l'hôte y accéderaient aussi). `OLLAMA_BASE_URL=http://172.18.0.1:11434`. Ollama lui-même n'est pas modifié. Désinstallation : `sudo triage-agent/host/install-ollama-bridge.sh --uninstall`.
Si `soc_backbone` est recréé avec un autre sous-réseau, relancer `--apply` (les unités sont rendues depuis Docker).

### Agent de triage (phase 2B) : indexer et module d'enrichissement

- `wazuh.indexer` est rattaché à `wazuh_net` **et** `soc_backbone` (lecture par le conteneur de triage avec `svc-soar`, lecture seule). Il n'est **pas** publié sur l'hôte.
- `triage-agent/triage_agent/` : `indexer.py` (client `_search` seul), `summarize.py` (résumé compact par alerte), `enrichment.py` (alertes liées, verdicts Defender, budget de tokens).
- Démonstration sur une alerte réelle : `triage-agent/scripts/enrich_demo.py <id d'alerte> [--tokens]` (à lancer depuis un conteneur sur `soc_backbone`). Tests : `python -m unittest discover -s tests` dans `triage-agent/`.

- Service de triage : `triage-agent/` (Dockerfile, `docker-compose.yml` inclus par le compose racine, `triage_agent/server.py`). Sans LLM à ce stade (verdict fixe `needs_review`). Aucun port publié, token dans `.env` (`TRIAGE_AGENT_TOKEN`). Audit : `docker exec triage-agent tail /var/log/triage/audit.jsonl`. Détails : `docs/upstream-notes.md` §49.

### Arrêt et redémarrage
```bash
docker compose stop                    # arrête sans rien supprimer
docker compose start                   # ou up -d ; les volumes nommés conservent les données
```
`docker compose down -v`, `docker volume rm` et `docker system prune` détruisent les données : ne pas les lancer sans décision explicite.
