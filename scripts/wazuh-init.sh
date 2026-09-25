#!/usr/bin/env bash
# Compte de service Wazuh en lecture seule pour la phase 2 (WAZUH_SVC_USER / WAZUH_SVC_PASSWORD, dans .env) :
#   - API du manager : utilisateur svc-soar rattaché au rôle RBAC natif "agents_readonly" (lecture des agents)
#   - Indexer : utilisateur svc-soar avec un rôle limité à la lecture de wazuh-alerts-* (l'API du manager ne sert pas les alertes :
#     elles sont dans l'indexer). Créé par l'API de sécurité de l'indexer, avec le compte admin.
# Idempotent. N'affiche jamais un mot de passe.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

get_var() { grep -E "^$1=" .env | head -1 | cut -d= -f2-; }
API="https://127.0.0.1:$(get_var WAZUH_API_PORT)"
SVC="$(get_var WAZUH_SVC_USER)"
SVC_PASS="$(get_var WAZUH_SVC_PASSWORD)"
if [ -z "$SVC" ] || [ -z "$SVC_PASS" ]; then
  echo "[!] WAZUH_SVC_USER / WAZUH_SVC_PASSWORD absents de .env" >&2
  exit 1
fi

CFG="$(mktemp)"
trap 'rm -f "$CFG"' EXIT
die() { echo "[!] $*" >&2; exit 1; }

# wapi <utilisateur:mot de passe|Bearer jeton> <méthode> <chemin> [corps JSON] : identifiants et corps hors ligne de commande
wapi() {
  local auth="$1" method="$2" path="$3" data="${4:-}"
  : > "$CFG"; chmod 600 "$CFG"
  case "$auth" in
    Bearer\ *) printf 'header = "Authorization: %s"\n' "$auth" > "$CFG" ;;
    *) printf 'user = "%s"\n' "$auth" > "$CFG" ;;
  esac
  if [ -n "$data" ]; then
    printf '%s' "$data" | curl -sk -K "$CFG" -X "$method" -H 'Content-Type: application/json' --data-binary @- "$API$path"
  else
    curl -sk -K "$CFG" -X "$method" "$API$path"
  fi
}
pj() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

# --- 1. API du manager (RBAC) ---
TOKEN="$(wapi "$(get_var API_USERNAME):$(get_var API_PASSWORD)" POST "/security/user/authenticate?raw=true")"
[ "${#TOKEN}" -gt 100 ] || die "authentification de $(get_var API_USERNAME) impossible"
BEARER="Bearer $TOKEN"

users="$(wapi "$BEARER" GET "/security/users?search=$SVC")"
uid="$(printf '%s' "$users" | pj "next((u['id'] for u in d['data']['affected_items'] if u['username']=='$SVC'), '')")"
if [ -z "$uid" ]; then
  payload="$(U="$SVC" P="$SVC_PASS" python3 -c 'import json,os; print(json.dumps({"username": os.environ["U"], "password": os.environ["P"]}))')"
  res="$(wapi "$BEARER" POST /security/users "$payload")"
  uid="$(printf '%s' "$res" | pj "d['data']['affected_items'][0]['id'] if d.get('error')==0 else ''")"
  [ -n "$uid" ] || die "création de $SVC (API) : $(printf '%s' "$res" | head -c 300)"
  echo "[+] Utilisateur d'API $SVC créé (id $uid)"
else
  echo "[=] Utilisateur d'API $SVC déjà présent (id $uid)"
fi

# Rôle natif agents_readonly (lecture seule sur les agents)
rid="$(wapi "$BEARER" GET "/security/roles?search=agents_readonly" | pj "next((r['id'] for r in d['data']['affected_items'] if r['name']=='agents_readonly'), '')")"
[ -n "$rid" ] || die "rôle agents_readonly introuvable"
res="$(wapi "$BEARER" POST "/security/users/$uid/roles?role_ids=$rid")"
echo "[+] $SVC rattaché au rôle agents_readonly (id $rid) : $(printf '%s' "$res" | pj "d.get('message', d)" | head -c 120)"

# --- 2. Indexer : lecture seule des alertes ---
IDX="docker exec -i wazuh.indexer bash -c"
iapi() { # iapi <méthode> <chemin> [corps sur stdin] : compte admin lu dans l'environnement du conteneur
  # Les variables entre apostrophes sont volontairement évaluées dans le conteneur
  # shellcheck disable=SC2016
  $IDX 'curl -sk -u "$INDEXER_USERNAME:$INDEXER_PASSWORD" -X '"$1"' -H "Content-Type: application/json" --data-binary @- https://localhost:9200'"$2"
}
role='{"index_permissions":[{"index_patterns":["wazuh-alerts-*"],"allowed_actions":["read"]}]}'
printf '%s' "$role" | iapi PUT /_plugins/_security/api/roles/svc_soar_alerts_ro | pj "d.get('status')" | grep -qE "OK|CREATED" || die "rôle svc_soar_alerts_ro"
echo "[+] Rôle indexer svc_soar_alerts_ro (lecture de wazuh-alerts-*)"
user="$(U="$SVC" P="$SVC_PASS" python3 -c 'import json,os; print(json.dumps({"password": os.environ["P"], "backend_roles": [], "attributes": {"created_by": "scripts/wazuh-init.sh"}}))')"
printf '%s' "$user" | iapi PUT "/_plugins/_security/api/internalusers/$SVC" | pj "d.get('status')" | grep -qE "OK|CREATED" || die "utilisateur indexer $SVC"
printf '{"users":["%s"]}' "$SVC" | iapi PUT /_plugins/_security/api/rolesmapping/svc_soar_alerts_ro | pj "d.get('status')" | grep -qE "OK|CREATED" || die "mapping du rôle"
echo "[+] Utilisateur indexer $SVC associé au rôle svc_soar_alerts_ro"
# Moindre privilège : le rôle par défaut own_index (mappé sur users:["*"]) autorisait $SVC à écrire dans un index portant son nom. Mappage vidé (phase 2B, 24/09).
printf '{"users":[],"description":"users:[*] mapping removed (least privilege, phase 2B)"}' | iapi PUT /_plugins/_security/api/rolesmapping/own_index | pj "d.get('status')" | grep -qE "OK|CREATED" || die "mapping own_index"
echo "[+] Mappage par défaut own_index retiré (aucun utilisateur ne peut écrire dans un index à son nom)"

# --- 3. Mot de passe partagé d'enrôlement (authd, <use_password>yes</use_password>) ---
# Idempotent : ne réécrit /var/ossec/etc/authd.pass que si son contenu diffère. Le mot de passe
# passe uniquement par stdin (jamais par argv/ps), et seul son hash est comparé/affiché.
ENROLL_PASS="$(get_var WAZUH_ENROLLMENT_PASSWORD)"
if [ -z "$ENROLL_PASS" ]; then
  echo "[!] WAZUH_ENROLLMENT_PASSWORD absent de .env" >&2
  exit 1
fi
WANT_HASH="$(printf '%s' "$ENROLL_PASS" | sha256sum | cut -d' ' -f1)"
CUR_HASH="$(docker exec wazuh.manager sh -c 'test -f /var/ossec/etc/authd.pass && sha256sum /var/ossec/etc/authd.pass | cut -d" " -f1' 2>/dev/null || true)"
if [ "$CUR_HASH" = "$WANT_HASH" ]; then
  echo "[=] /var/ossec/etc/authd.pass déjà à jour (hash $WANT_HASH)"
else
  printf '%s' "$ENROLL_PASS" | docker exec -i wazuh.manager sh -c \
    'cat > /var/ossec/etc/authd.pass && chmod 640 /var/ossec/etc/authd.pass && chown root:wazuh /var/ossec/etc/authd.pass'
  echo "[+] /var/ossec/etc/authd.pass écrit (hash $WANT_HASH, 640, root:wazuh)"
fi
