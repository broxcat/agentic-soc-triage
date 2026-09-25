#!/usr/bin/env bash
# Réconciliation de la stack au démarrage de la machine (et après un redémarrage de Docker).
#
# Défaut corrigé (incidents du 23/09 et du 24/09) : au boot, Docker démarre les conteneurs avant que le DHCP ait attribué l'adresse LAN
# (SOC_AGENT_BIND_IP). Le bind du port 1514 de wazuh.manager échoue (« cannot assign requested address »), le conteneur reste ARRÊTÉ
# (restart: unless-stopped ne relance pas un démarrage échoué), puis un démarrage manuel le laisse attaché à wazuh_net SEULEMENT (sans soc_backbone) :
# intégration Wazuh -> Shuffle inopérante, DOCKER-USER périmé. Ce script :
#   1. attend que Docker réponde, puis que l'adresse SOC_AGENT_BIND_IP soit présente sur la machine (les ports agents restent publiés sur cette IP,
#      jamais sur 0.0.0.0) ;
#   2. lance « docker compose up -d » (démarre un conteneur dont le démarrage avait échoué) ;
#   3. répare l'attachement réseau partiel : tout service dont un réseau déclaré manque (scripts/network_drift.py) est recréé
#      (« docker compose up -d --force-recreate --no-deps <service> ») ;
#   4. réapplique DOCKER-USER (idempotent) et exécute healthcheck.sh ; le code de sortie est celui du healthcheck.
#
# Usage : boot-reconcile.sh             réconcilie
#         boot-reconcile.sh --check     ne change RIEN : affiche l'IP, les conteneurs non démarrés et les écarts de réseau
# Variables : RECONCILE_WAIT_TIMEOUT (secondes d'attente de l'IP, défaut 300), SOC_AGENT_BIND_IP (surcharge de .env, pour les tests),
#             RECONCILE_SKIP_UP=1 (TEST UNIQUEMENT : saute « docker compose up -d » pour exercer seule la réparation d'attachement ;
#             Compose v5.5.1 répare parfois de lui-même un attachement partiel, mais pas le 23/09 : l'étape 3 est le filet de sécurité).
# Effet voulu de « up -d » : un conteneur arrêté à la main sera redémarré (la stack est censée tourner en entier).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1
CHECK=0; [ "${1:-}" = "--check" ] && CHECK=1
WAIT="${RECONCILE_WAIT_TIMEOUT:-300}"
log() { printf '[boot-reconcile] %s\n' "$*"; }

BIND_IP="${SOC_AGENT_BIND_IP:-$(grep -E '^SOC_AGENT_BIND_IP=' .env | head -1 | cut -d= -f2-)}"

# 1a. Docker répond ?
for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 2; done
docker info >/dev/null 2>&1 || { log "ERREUR : le démon Docker ne répond pas"; exit 1; }

# 1b. L'adresse de publication des ports agents est-elle présente ?
ip_present() { ip -4 -o addr show | grep -q "inet ${BIND_IP}/"; }
case "$BIND_IP" in
  ""|0.0.0.0|127.0.0.1) log "SOC_AGENT_BIND_IP='${BIND_IP}' : pas d'attente d'adresse" ;;
  *)
    if [ "$CHECK" = 1 ]; then
      if ip_present; then log "adresse ${BIND_IP} : PRÉSENTE"; else log "adresse ${BIND_IP} : ABSENTE (un démarrage réel attendrait jusqu'à ${WAIT} s)"; fi
    else
      waited=0
      until ip_present; do
        [ "$waited" -ge "$WAIT" ] && { log "ERREUR : adresse ${BIND_IP} toujours absente après ${WAIT} s : aucune action (docker compose échouerait sur le bind du port 1514)"; exit 1; }
        [ "$waited" = 0 ] && log "attente de l'adresse ${BIND_IP} (max ${WAIT} s)..."
        sleep 2; waited=$((waited + 2))
      done
      log "adresse ${BIND_IP} présente (attente : ${waited} s)"
    fi ;;
esac

# 2. Conteneurs non démarrés
if [ "$CHECK" = 1 ]; then
  down="$(docker compose ps -a --format '{{.Name}} {{.State}}' 2>/dev/null | awk '$2 != "running" {print $1" ("$2")"}')"
  [ -n "$down" ] && log "conteneurs NON démarrés : $(echo "$down" | tr '\n' ' ')" || log "tous les conteneurs du projet tournent"
elif [ "${RECONCILE_SKIP_UP:-0}" = 1 ]; then
  log "docker compose up -d SAUTÉ (RECONCILE_SKIP_UP=1, test uniquement)"
else
  log "docker compose up -d"
  docker compose up -d --wait --wait-timeout 300 2>&1 | tail -5 | sed 's/^/[compose] /'
fi

# 3. Écarts de rattachement réseau
drift="$(python3 scripts/network_drift.py | awk -F'|' '$5 != "" {print}')"
if [ -z "$drift" ]; then
  log "rattachement réseau : aucun écart"
else
  echo "$drift" | while IFS='|' read -r svc cn want have missing; do
    log "ÉCART : ${cn} attendu [${want}], réel [${have}], manquant [${missing}]"
  done
  if [ "$CHECK" = 0 ]; then
    echo "$drift" | cut -d'|' -f1 | while read -r svc; do
      log "recréation de ${svc} (docker compose up -d --force-recreate --no-deps)"
      docker compose up -d --force-recreate --no-deps --wait --wait-timeout 300 "$svc" 2>&1 | tail -3 | sed 's/^/[compose] /'
    done
    remaining="$(python3 scripts/network_drift.py | awk -F'|' '$5 != "" {print}')"
    [ -n "$remaining" ] && log "ERREUR : écarts restants après réparation : $remaining" || log "rattachement réseau réparé"
  fi
fi

# 4. DOCKER-USER (idempotent) puis healthcheck
if [ "$CHECK" = 0 ]; then
  [ "$(id -u)" = 0 ] && bash scripts/apply-docker-user-fw.sh 2>&1 | sed 's/^/[docker-user] /' | tail -3
  log "healthcheck :"
  bash scripts/healthcheck.sh 2>&1 | grep -E 'KO|OK \]' | sed 's/^/[healthcheck] /'
  exit "${PIPESTATUS[0]}"
fi
exit 0
