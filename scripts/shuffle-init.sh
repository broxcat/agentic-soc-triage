#!/usr/bin/env bash
# Crée le compte admin de Shuffle par l'API et range sa clé d'API dans .env (SHUFFLE_API_KEY).
# Endpoints (backend/go-app/main.go, Shuffle v2.2.1) :
#   GET  /api/v1/checkusers      : {"reason": "stay"} tant qu'aucun utilisateur n'existe
#   POST /api/v1/register        : {"username","password"} ; le premier utilisateur devient admin
#   POST /api/v1/login           : cookie de session
#   GET  /api/v1/generateapikey  : génère une clé et la renvoie dans {"apikey": "..."}
# Idempotent ; n'affiche jamais le mot de passe ni la clé.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

get_var() { grep -E "^$1=" .env | head -1 | cut -d= -f2-; }
BASE="https://localhost:$(get_var SHUFFLE_HTTPS_PORT)"
USER_NAME="$(get_var SHUFFLE_ADMIN_USER)"
USER_PASS="$(get_var SHUFFLE_ADMIN_PASSWORD)"
if [ -z "$USER_NAME" ] || [ -z "$USER_PASS" ]; then
  echo "[!] SHUFFLE_ADMIN_USER / SHUFFLE_ADMIN_PASSWORD absents de .env" >&2
  exit 1
fi

JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT
CREDS="$(USER_NAME="$USER_NAME" USER_PASS="$USER_PASS" python3 -c 'import json,os; print(json.dumps({"username": os.environ["USER_NAME"], "password": os.environ["USER_PASS"]}))')"

api() { # api <méthode> <chemin> [corps] : affiche le corps, code HTTP sur stderr
  if [ -n "${3:-}" ]; then
    printf '%s' "$3" | curl -sk -X "$1" -b "$JAR" -c "$JAR" -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}' "$BASE$2"
  else
    curl -sk -X "$1" -b "$JAR" -c "$JAR" -H 'Content-Type: application/json' -w '\n%{http_code}' "$BASE$2"
  fi
}

# 1. Inscription du premier utilisateur, seulement si aucun n'existe
if api GET /api/v1/checkusers | grep -q '"reason": *"stay"'; then
  echo "[+] Aucun utilisateur : inscription de $USER_NAME"
  out="$(api POST /api/v1/register "$CREDS")"
  code="${out##*$'\n'}"
  [ "$code" = 200 ] || { echo "[!] register : HTTP $code" >&2; exit 1; }
else
  echo "[=] Des utilisateurs existent déjà : pas d'inscription"
fi

# 2. Connexion
out="$(api POST /api/v1/login "$CREDS")"
code="${out##*$'\n'}"
[ "$code" = 200 ] || { echo "[!] login : HTTP $code (compte $USER_NAME)" >&2; exit 1; }
echo "[+] Connexion OK"

# 3. Clé d'API
out="$(api GET /api/v1/generateapikey)"
code="${out##*$'\n'}"
[ "$code" = 200 ] || { echo "[!] generateapikey : HTTP $code" >&2; exit 1; }
KEY="$(printf '%s' "${out%$'\n'*}" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("apikey",""))')"
[ "${#KEY}" -ge 36 ] || { echo "[!] clé d'API absente ou trop courte" >&2; exit 1; }

# Remplacement de la seule ligne SHUFFLE_API_KEY (la valeur ne passe pas par la ligne de commande)
KEY="$KEY" python3 - <<'EOF'
import os, re
s = open(".env").read()
s = re.sub(r"(?m)^SHUFFLE_API_KEY=.*$", lambda m: "SHUFFLE_API_KEY=" + os.environ["KEY"], s)
open(".env", "w").write(s)
EOF
chmod 600 .env
echo "[+] SHUFFLE_API_KEY enregistrée dans .env (${#KEY} caractères)"
