#!/usr/bin/env bash
# Post-installation TheHive par l'API v1 (chemins et champs : client officiel thehive4py 2.1, vérifiés sur l'instance) :
#   1. change le mot de passe de l'admin par défaut (admin@thehive.local / secret) -> THEHIVE_ADMIN_PASSWORD
#   2. crée l'organisation THEHIVE_ORG (SOC-PoC)
#   3. crée le profil THEHIVE_SERVICE_PROFILE (alertes, cas, observables : création et mise à jour)
#   4. crée les comptes de service svc-shuffle et svc-llm (type Service) et range leurs clés d'API dans .env
# Idempotent. N'affiche jamais un mot de passe ni une clé.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

get_var() { grep -E "^$1=" .env | head -1 | cut -d= -f2-; }
BASE="https://localhost:$(get_var THEHIVE_HTTPS_PORT)$(get_var THEHIVE_CONTEXT)"
ADMIN="$(get_var THEHIVE_ADMIN_USER)"
NEWPASS="$(get_var THEHIVE_ADMIN_PASSWORD)"
ORG="$(get_var THEHIVE_ORG)"
PROFILE="$(get_var THEHIVE_SERVICE_PROFILE)"
DEFAULT_PASS="secret"   # identifiants par défaut documentés par StrangeBee

# Permissions du profil de service : noms lus sur l'instance (profil analyst).
# manageObservable est une permission unique (elle inclut la suppression) : TheHive n'expose pas de granularité plus fine.
PERMS='["manageAlert/create","manageAlert/update","manageCase/create","manageCase/update","manageObservable"]'

CFG="$(mktemp)"
trap 'rm -f "$CFG"' EXIT

# api <utilisateur:mot de passe> <méthode> <chemin> [corps JSON] : écrit le corps puis le code HTTP sur la dernière ligne.
# Identifiants et corps passent par un fichier de configuration curl (600) et stdin : rien dans la ligne de commande.
api() {
  local cred="$1" method="$2" path="$3" data="${4:-}"
  : > "$CFG"; chmod 600 "$CFG"
  printf 'user = "%s"\n' "$cred" > "$CFG"
  if [ -n "$data" ]; then
    printf '%s' "$data" | curl -sk -K "$CFG" -X "$method" -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}' "$BASE$path"
  else
    curl -sk -K "$CFG" -X "$method" -w '\n%{http_code}' "$BASE$path"
  fi
}
body() { printf '%s' "${1%$'\n'*}"; }
code() { printf '%s' "${1##*$'\n'}"; }
json() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }
die() { echo "[!] $*" >&2; exit 1; }

# 1. Mot de passe de l'admin
out="$(api "$ADMIN:$NEWPASS" GET /api/v1/user/current || true)"
if [ "$(code "$out")" = 200 ]; then
  echo "[=] Mot de passe admin déjà changé"
else
  out="$(api "$ADMIN:$DEFAULT_PASS" GET /api/v1/user/current || true)"
  [ "$(code "$out")" = 200 ] || die "connexion admin impossible (ni mot de passe par défaut, ni THEHIVE_ADMIN_PASSWORD) : HTTP $(code "$out")"
  ADMIN_ID="$(body "$out" | json 'd["_id"]')"
  payload="$(NEW="$NEWPASS" OLD="$DEFAULT_PASS" python3 -c 'import json,os; print(json.dumps({"password": os.environ["NEW"], "currentPassword": os.environ["OLD"]}))')"
  out="$(api "$ADMIN:$DEFAULT_PASS" POST "/api/v1/user/$ADMIN_ID/password/change" "$payload")"
  [ "$(code "$out")" = 204 ] || [ "$(code "$out")" = 200 ] || die "changement du mot de passe admin : HTTP $(code "$out") $(body "$out" | head -c 200)"
  echo "[+] Mot de passe admin changé (THEHIVE_ADMIN_PASSWORD)"
fi
CRED="$ADMIN:$NEWPASS"

# 2. Organisation
q='{"query":[{"_name":"listOrganisation"}]}'
out="$(api "$CRED" POST /api/v1/query "$q")"
[ "$(code "$out")" = 200 ] || die "liste des organisations : HTTP $(code "$out")"
if body "$out" | json "'$ORG' in [o['name'] for o in d]" | grep -q True; then
  echo "[=] Organisation $ORG déjà présente"
else
  out="$(api "$CRED" POST /api/v1/organisation "$(printf '{"name":"%s","description":"Organisation du PoC SOC IA agentique"}' "$ORG")")"
  [ "$(code "$out")" = 201 ] || [ "$(code "$out")" = 200 ] || die "création de l'organisation : HTTP $(code "$out") $(body "$out" | head -c 200)"
  echo "[+] Organisation $ORG créée"
fi

# 3. Profil de service
q='{"query":[{"_name":"listProfile"}]}'
out="$(api "$CRED" POST /api/v1/query "$q")"
if body "$out" | json "'$PROFILE' in [p['name'] for p in d]" | grep -q True; then
  echo "[=] Profil $PROFILE déjà présent"
else
  out="$(api "$CRED" POST /api/v1/profile "$(printf '{"name":"%s","permissions":%s}' "$PROFILE" "$PERMS")")"
  [ "$(code "$out")" = 201 ] || [ "$(code "$out")" = 200 ] || die "création du profil : HTTP $(code "$out") $(body "$out" | head -c 200)"
  echo "[+] Profil $PROFILE créé"
fi

# 4. Comptes de service et clés d'API : <login>:<variable .env>
store_key() { # store_key <variable> <valeur> : remplace la ligne dans .env sans passer la clé en argument
  VAR="$1" KEY="$2" python3 - <<'EOF'
import os, re
s = open(".env").read()
s = re.sub(r"(?m)^%s=.*$" % os.environ["VAR"], lambda m: "%s=%s" % (os.environ["VAR"], os.environ["KEY"]), s)
open(".env", "w").write(s)
EOF
  chmod 600 .env
}
for pair in "svc-shuffle:THEHIVE_API_KEY_SHUFFLE" "svc-llm:THEHIVE_API_KEY_LLM"; do
  name="${pair%%:*}" var="${pair##*:}"
  # TheHive impose une adresse e-mail comme login (erreur error.pattern sinon)
  login="${name}@soc-poc.local"
  out="$(api "$CRED" GET "/api/v1/user/$login" || true)"
  if [ "$(code "$out")" = 200 ]; then
    echo "[=] Compte $name ($login) déjà présent"
  else
    out="$(api "$CRED" POST /api/v1/user "$(printf '{"login":"%s","name":"%s","profile":"%s","organisation":"%s","type":"Service"}' "$login" "$name" "$PROFILE" "$ORG")")"
    [ "$(code "$out")" = 201 ] || [ "$(code "$out")" = 200 ] || die "création de $login : HTTP $(code "$out") $(body "$out" | head -c 200)"
    echo "[+] Compte de service $name ($login) créé (profil $PROFILE, organisation $ORG)"
  fi
  # La clé n'est lisible qu'à sa génération : on la renouvelle seulement si .env n'en contient pas
  if [ -z "$(get_var "$var")" ]; then
    out="$(api "$CRED" POST "/api/v1/user/$login/key/renew" || true)"
    [ "$(code "$out")" = 200 ] || die "clé d'API de $login : HTTP $(code "$out")"
    key="$(body "$out" | tr -d '"\n')"
    [ "${#key}" -ge 20 ] || die "clé d'API de $login trop courte"
    store_key "$var" "$key"
    echo "[+] $var enregistrée dans .env (${#key} caractères)"
  else
    echo "[=] $var déjà renseignée"
  fi
done
