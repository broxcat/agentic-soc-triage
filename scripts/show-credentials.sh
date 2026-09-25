#!/usr/bin/env bash
# Affiche les URL d'accès et les identifiants (lus dans .env). À lancer à la main, dans un terminal.
# Refuse de s'exécuter si la sortie est redirigée (fichier, pipe, journal) pour ne pas écrire de mots de passe en clair.
set -euo pipefail

if [ ! -t 1 ]; then
  echo "[!] La sortie n'est pas un terminal : refus d'afficher les identifiants." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[ -f .env ] || { echo "[!] .env absent" >&2; exit 1; }

get_var() { grep -E "^$1=" .env | head -1 | cut -d= -f2-; }
LAN_IP="$(get_var SOC_AGENT_BIND_IP)"

# show <titre> <url locale> <url LAN ou vide> <utilisateur> <mot de passe> [note]
show() {
  printf '\n== %s\n' "$1"
  printf '   URL locale : %s\n' "$2"
  [ -n "$3" ] && printf '   URL LAN    : %s\n' "$3"
  printf '   Utilisateur: %s\n' "$4"
  printf '   Mot de passe: %s\n' "$5"
  [ -n "${6:-}" ] && printf '   Note       : %s\n' "$6"
  return 0
}

show "Wazuh Dashboard" \
  "https://localhost:$(get_var WAZUH_DASHBOARD_PORT)" "https://${LAN_IP}:$(get_var WAZUH_DASHBOARD_PORT)" \
  "$(get_var INDEXER_USERNAME)" "$(get_var INDEXER_PASSWORD)"

# L'API est liée à SOC_API_BIND_IP (127.0.0.1 par défaut) : pas d'URL LAN
API_BIND="$(get_var SOC_API_BIND_IP)"
show "Wazuh API (administrateur)" \
  "https://${API_BIND}:$(get_var WAZUH_API_PORT)" "" \
  "$(get_var API_USERNAME)" "$(get_var API_PASSWORD)" \
  "jeton : POST /security/user/authenticate?raw=true (authentification basique)"

show "Wazuh compte de service (phase 2, lecture seule)" \
  "https://${API_BIND}:$(get_var WAZUH_API_PORT)" "" \
  "$(get_var WAZUH_SVC_USER)" "$(get_var WAZUH_SVC_PASSWORD)" \
  "API : rôle agents_readonly ; indexer (interne, non publié) : lecture de wazuh-alerts-*"

show "Wazuh mot de passe d'enrôlement (authd, port ${LAN_IP}:$(get_var WAZUH_ENROLL_PORT))" \
  "" "" \
  "(sans utilisateur : mot de passe partagé)" "$(get_var WAZUH_ENROLLMENT_PASSWORD)" \
  "à passer en WAZUH_REGISTRATION_PASSWORD lors de l'installation du paquet wazuh-agent sur la machine distante"

THEHIVE_URL="https://localhost:$(get_var THEHIVE_HTTPS_PORT)$(get_var THEHIVE_CONTEXT)/"
THEHIVE_LAN="https://${LAN_IP}:$(get_var THEHIVE_HTTPS_PORT)$(get_var THEHIVE_CONTEXT)/"
show "TheHive (admin de la plateforme)" "$THEHIVE_URL" "$THEHIVE_LAN" \
  "$(get_var THEHIVE_ADMIN_USER)" "$(get_var THEHIVE_ADMIN_PASSWORD)" \
  "organisation $(get_var THEHIVE_ORG) ; les identifiants par défaut de StrangeBee ont été remplacés"
show "TheHive svc-shuffle (clé d'API, type Service)" "$THEHIVE_URL" "" \
  "svc-shuffle@soc-poc.local" "$(get_var THEHIVE_API_KEY_SHUFFLE)" \
  "pas de connexion web : en-tête « Authorization: Bearer <clé> » sur $(get_var THEHIVE_CONTEXT)/api/v1/..."
show "TheHive svc-llm (clé d'API, type Service, phase 2)" "$THEHIVE_URL" "" \
  "svc-llm@soc-poc.local" "$(get_var THEHIVE_API_KEY_LLM)" \
  "pas de connexion web : en-tête « Authorization: Bearer <clé> »"

show "Shuffle" \
  "https://localhost:$(get_var SHUFFLE_HTTPS_PORT)" "https://${LAN_IP}:$(get_var SHUFFLE_HTTPS_PORT)" \
  "$(get_var SHUFFLE_ADMIN_USER)" "$(get_var SHUFFLE_ADMIN_PASSWORD)" \
  "clé d'API : SHUFFLE_API_KEY = $(get_var SHUFFLE_API_KEY)"

printf '\nCertificats auto-signés : l'"'"'avertissement du navigateur est attendu.\n'
