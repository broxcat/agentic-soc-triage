#!/usr/bin/env bash
# Certificats auto-signés : Wazuh (outil officiel) et TheHive/Shuffle (openssl).
# Idempotent : ne régénère pas ce qui existe. Utiliser --force pour tout refaire (écrase certs/).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1

# Version de l'image et de l'outil de certificats : lues dans .env
get_var() { grep -E "^$1=" .env | head -1 | cut -d= -f2-; }
WAZUH_CERTS_IMAGE="wazuh/wazuh-certs-generator:$(get_var WAZUH_CERTS_GENERATOR_VERSION)"
WAZUH_MAJOR_MINOR="$(get_var WAZUH_VERSION | cut -d. -f1,2)"

mkdir -p certs/wazuh certs/thehive certs/shuffle

# --- Wazuh : outil officiel (équivalent de single-node/generate-indexer-certs.yml, mais écrit
# dans certs/wazuh au lieu du dépôt upstream, qui reste en lecture seule) ---
if [ "$FORCE" = 0 ] && [ -f certs/wazuh/root-ca.pem ] && [ -f certs/wazuh/wazuh.indexer.pem ]; then
  echo "[=] Certificats Wazuh déjà présents"
else
  echo "[+] Certificats Wazuh ($WAZUH_CERTS_IMAGE, outil $WAZUH_MAJOR_MINOR)"
  # L'entrypoint de l'outil exige root : les fichiers sont créés en root, puis rendus à l'utilisateur courant
  docker run --rm \
    -e CERT_TOOL_VERSION="$WAZUH_MAJOR_MINOR" \
    -v "$ROOT/certs/wazuh:/certificates/" \
    -v "$ROOT/wazuh/config/certs.yml:/config/certs.yml:ro" \
    "$WAZUH_CERTS_IMAGE"
  docker run --rm --entrypoint chown \
    -v "$ROOT/certs/wazuh:/certificates/" \
    "$WAZUH_CERTS_IMAGE" -R "$(id -u):$(id -g)" /certificates
fi

# SAN des certificats TheHive et Shuffle : localhost, 127.0.0.1 et l'IP LAN de l'hôte (SOC_AGENT_BIND_IP)
BIND_IP="$(get_var SOC_AGENT_BIND_IP)"
SAN="DNS:localhost,IP:127.0.0.1"
if [[ "$BIND_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  SAN="$SAN,IP:$BIND_IP"
fi

# gen_self_signed <dossier> <certificat> <clé> : RSA 4096, 825 jours. Régénéré si le SAN attendu manque.
gen_self_signed() {
  local dir="$1" crt="$2" key="$3"
  if [ "$FORCE" = 0 ] && [ -f "$dir/$crt" ] && [ -f "$dir/$key" ]; then
    if [ -z "$BIND_IP" ] || openssl x509 -in "$dir/$crt" -noout -ext subjectAltName 2>/dev/null | grep -q "IP Address:$BIND_IP"; then
      echo "[=] $dir/$crt déjà présent (SAN conforme)"
      return
    fi
    echo "[~] $dir/$crt : SAN sans $BIND_IP, régénération"
  fi
  echo "[+] Certificat auto-signé $dir/$crt (SAN $SAN)"
  # Une clé d'une génération précédente peut appartenir à un autre UID : on la supprime d'abord
  rm -f "$dir/$crt" "$dir/$key"
  openssl req -x509 -nodes -newkey rsa:4096 -days 825 \
    -keyout "$dir/$key" -out "$dir/$crt" \
    -subj "/CN=localhost" \
    -addext "subjectAltName=$SAN" 2>/dev/null
}

# TheHive : lu par nginx (server.crt / server.key)
gen_self_signed certs/thehive server.crt server.key
# Shuffle : le frontend lit fullchain.pem et privkey.pem (montés sur /etc/nginx/fullchain.cert.pem et privkey.pem)
gen_self_signed certs/shuffle fullchain.pem privkey.pem

chmod 700 certs certs/wazuh certs/thehive certs/shuffle

# --- Permissions et propriétaires (reproductible, à chaque exécution) ---
# chown vers un autre UID exige root : on passe par un conteneur (image de l'outil de certificats, déjà présente).
# Clés privées montées dans les conteneurs : mode 600, propriétaire = UID qui les lit :
#   - wazuh.indexer-key.pem, admin-key.pem : 1000:1000 (utilisateur wazuh-indexer, wazuh-indexer/Dockerfile l.50-51 et USER l.86)
#   - wazuh.dashboard-key.pem : 1000:1000 (utilisateur wazuh-dashboard, wazuh-dashboard/Dockerfile l.66-67)
#   - wazuh.manager-key.pem : 0:0 (manager sous s6-overlay, sans USER : filebeat tourne en root)
#   - thehive/server.key, shuffle/privkey.pem : 0:0 (le processus maître de nginx, root, charge les clés)
# Le reste (certificats publics 644, clés des CA 400) appartient à l'utilisateur courant.
echo "[+] Permissions et propriétaires"
docker run --rm --entrypoint bash \
  -v "$ROOT/certs:/c" \
  "$WAZUH_CERTS_IMAGE" -c "
    set -e
    cd /c
    chown -R $(id -u):$(id -g) .
    chmod 644 wazuh/*.pem thehive/server.crt shuffle/fullchain.pem
    chmod 400 wazuh/root-ca.key wazuh/root-ca-manager.key
    chown 1000:1000 wazuh/wazuh.indexer-key.pem wazuh/admin-key.pem wazuh/wazuh.dashboard-key.pem
    chown 0:0 wazuh/wazuh.manager-key.pem thehive/server.key shuffle/privkey.pem
    chmod 600 wazuh/wazuh.indexer-key.pem wazuh/admin-key.pem wazuh/wazuh.dashboard-key.pem \
              wazuh/wazuh.manager-key.pem thehive/server.key shuffle/privkey.pem
  "
echo "Certificats prêts dans certs/."
