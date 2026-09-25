#!/usr/bin/env bash
# Vérifie les prérequis avant tout démarrage. Sortie : une ligne OK/KO par contrôle, code 1 si un KO.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

FAILED=0
ok() { printf '[ OK ] %s\n' "$*"; }
ko() { printf '[ KO ] %s\n' "$*"; FAILED=1; }

if [ ! -f .env ]; then
  ko ".env absent : lancer scripts/gen-secrets.sh"
  exit 1
fi
get_var() { grep -E "^$1=" .env | head -1 | cut -d= -f2-; }

# 1. SOC_AGENT_BIND_IP : renseignée et présente sur une interface
BIND_IP="$(get_var SOC_AGENT_BIND_IP)"
if [ -z "$BIND_IP" ] || [ "$BIND_IP" = "CHANGE_ME_LAN_IP" ]; then
  ko "SOC_AGENT_BIND_IP non renseignée dans .env (valeur : ${BIND_IP:-vide})"
elif ip -4 -o addr show | awk '{print $4}' | cut -d/ -f1 | grep -qx "$BIND_IP"; then
  ok "SOC_AGENT_BIND_IP=$BIND_IP présente sur l'interface $(ip -4 -o addr show | awk -v ip="$BIND_IP" '$4 ~ "^"ip"/" {print $2}')"
else
  ko "SOC_AGENT_BIND_IP=$BIND_IP absente des interfaces de l'hôte"
fi

# 2. RAM disponible : somme des mem_limit (~14,3 Go) + marge pour l'hôte et le LLM de la phase 2
MIN_GB=16
AVAIL_GB=$(awk '/MemAvailable/ {printf "%d", $2/1024/1024}' /proc/meminfo)
if [ "$AVAIL_GB" -ge "$MIN_GB" ]; then
  ok "RAM disponible : ${AVAIL_GB} Go (minimum ${MIN_GB} Go)"
else
  ko "RAM disponible : ${AVAIL_GB} Go (minimum ${MIN_GB} Go)"
fi

# 3. vm.max_map_count
MAP_COUNT=$(sysctl -n vm.max_map_count)
if [ "$MAP_COUNT" -ge 262144 ]; then
  ok "vm.max_map_count=$MAP_COUNT"
else
  ko "vm.max_map_count=$MAP_COUNT (minimum 262144) : lancer scripts/bootstrap.sh"
fi

# 4. Ports libres (tcp en écoute), lus dans .env
for var in WAZUH_DASHBOARD_PORT WAZUH_API_PORT WAZUH_AGENT_PORT WAZUH_ENROLL_PORT THEHIVE_HTTPS_PORT SHUFFLE_HTTPS_PORT; do
  port="$(get_var "$var")"
  if [ -z "$port" ]; then
    ko "$var absent de .env"
  elif ss -H -ltnup 2>/dev/null | awk '{print $5}' | grep -qE "[:.]${port}$"; then
    ko "port $port ($var) déjà utilisé : $(ss -H -ltnup 2>/dev/null | awk -v p=":${port}$" '$5 ~ p {print $5, $7}' | head -1)"
  else
    ok "port $port ($var) libre"
  fi
done

# 5. Réseau soc_backbone
if docker network inspect soc_backbone >/dev/null 2>&1; then
  ok "réseau soc_backbone présent (driver $(docker network inspect -f '{{.Driver}}' soc_backbone))"
else
  ko "réseau soc_backbone absent : lancer scripts/bootstrap.sh"
fi

# 6. Certificats (existence : certaines clés appartiennent à root, elles ne sont pas lisibles ici)
CERTS=(
  certs/wazuh/root-ca.pem certs/wazuh/root-ca-manager.pem certs/wazuh/admin.pem certs/wazuh/admin-key.pem
  certs/wazuh/wazuh.indexer.pem certs/wazuh/wazuh.indexer-key.pem certs/wazuh/wazuh.manager.pem certs/wazuh/wazuh.manager-key.pem
  certs/wazuh/wazuh.dashboard.pem certs/wazuh/wazuh.dashboard-key.pem
  certs/thehive/server.crt certs/thehive/server.key certs/shuffle/fullchain.pem certs/shuffle/privkey.pem
)
missing=0
for f in "${CERTS[@]}"; do
  [ -e "$f" ] || { ko "certificat manquant : $f"; missing=1; }
done
[ "$missing" = 0 ] && ok "certificats présents (${#CERTS[@]} fichiers)"

# 7. Aucun conteneur hors compose ne publie de port (ex. tenzir-node lancé par orborus) et aucun conteneur tenzir
if docker ps -a --format '{{.Names}}' --filter name=tenzir | grep -q .; then
  ko "conteneur tenzir présent : $(docker ps -a --format '{{.Names}}' --filter name=tenzir | tr '\n' ' ')"
else
  ok "aucun conteneur tenzir"
fi
STRAY="$(docker ps --format '{{.Names}}|{{.Label "com.docker.compose.project"}}|{{.Ports}}' | awk -F'|' '$2 != "soc-ai-agentic" && $3 ~ /->/ {print $1" ("$3")"}')"
if [ -n "$STRAY" ]; then
  ko "conteneur(s) hors compose publiant un port : $STRAY"
else
  ok "aucun conteneur hors compose ne publie de port"
fi

echo
if [ "$FAILED" = 0 ]; then
  echo "Preflight : tous les contrôles sont OK."
else
  echo "Preflight : au moins un contrôle est KO, ne pas démarrer." >&2
  exit 1
fi
