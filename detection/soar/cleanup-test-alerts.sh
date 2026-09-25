#!/usr/bin/env bash
# Supprime les alertes de TEST TheHive de l'organisation SOC-PoC : type "shuffle-test" (étape A) et sourceRef "wazuh-test-*" (tests du mapping, étape B).
# Les vraies alertes Wazuh (sourceRef "wazuh-<epoch>.<compteur>") ne sont PAS touchées.
# Aucun compte de service n'a manageAlert/delete (profil soc-service) : il faut la clé d'API d'un utilisateur de SOC-PoC au profil
# "org-admin" ou "analyst" (seuls profils avec manageAlert/delete). Routes vérifiées le 23/09 (403 « manageAlert/delete » avec un compte de service) :
#   DELETE /api/v1/alert/{alertId}      POST /api/v1/alert/delete/_bulk  (corps {"ids":[...]})
# Usage : THEHIVE_DELETE_API_KEY=<clé d'un org-admin de SOC-PoC> detection/soar/cleanup-test-alerts.sh   (ajouter --yes pour supprimer)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${THEHIVE_DELETE_API_KEY:?variable THEHIVE_DELETE_API_KEY absente}"
CTX="$(grep -E '^THEHIVE_CONTEXT=' "$ROOT/.env" | cut -d= -f2-)"; PORT="$(grep -E '^THEHIVE_HTTPS_PORT=' "$ROOT/.env" | cut -d= -f2-)"
BASE="https://localhost:${PORT}${CTX}/api/v1"
CFG="$(mktemp)"; trap 'rm -f "$CFG"' EXIT; chmod 600 "$CFG"
printf 'header = "Authorization: Bearer %s"\n' "$THEHIVE_DELETE_API_KEY" > "$CFG"
IDS="$(curl -sk -K "$CFG" -H 'Content-Type: application/json' -X POST "$BASE/query" \
  -d '{"query":[{"_name":"listAlert"},{"_name":"filter","_or":[{"_eq":{"_field":"type","_value":"shuffle-test"}},{"_like":{"_field":"sourceRef","_value":"wazuh-test-*"}}]}]}' | python3 -c 'import sys,json; print(json.dumps([a["_id"] for a in json.load(sys.stdin)]))')"
echo "Alertes de test trouvées : $IDS"
[ "${1:-}" = "--yes" ] || { echo "Simulation : relancer avec --yes pour supprimer."; exit 0; }
curl -sk -K "$CFG" -H 'Content-Type: application/json' -X POST "$BASE/alert/delete/_bulk" -d "{\"ids\":$IDS}" -w '\nHTTP %{http_code}\n'
