#!/usr/bin/env bash
# Tests de connectivité inter-stacks depuis un conteneur curlimages/curl sur soc_backbone (le contexte réseau de Shuffle),
# plus un test depuis wazuh.manager. Une ligne OK/KO par test, avec le code HTTP. Code de sortie 1 si un test échoue.
# Ne prouve pas le réseau d'un conteneur d'app Shuffle réel : voir docs/upstream-notes.md §13 (test par workflow).
# Les identifiants passent par l'environnement du conteneur (-e VAR sans valeur), jamais par la ligne de commande.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

get_var() { grep -E "^$1=" .env | head -1 | cut -d= -f2-; }
CURL_IMAGE="curlimages/curl:8.22.0"
export WAZUH_SVC_USER WAZUH_SVC_PASSWORD THEHIVE_API_KEY_SHUFFLE THEHIVE_API_KEY_LLM
WAZUH_SVC_USER="$(get_var WAZUH_SVC_USER)"
WAZUH_SVC_PASSWORD="$(get_var WAZUH_SVC_PASSWORD)"
THEHIVE_API_KEY_SHUFFLE="$(get_var THEHIVE_API_KEY_SHUFFLE)"
THEHIVE_API_KEY_LLM="$(get_var THEHIVE_API_KEY_LLM)"
CTX="$(get_var THEHIVE_CONTEXT)"
WPORT=55000
FAILED=0

# result <OK|KO> <libellé> <détail> ; expect_ko : test dont l'échec est le résultat attendu
result() {
  if [ "$1" = OK ]; then printf '[ OK ] %-58s %s\n' "$2" "$3"
  else printf '[ KO ] %-58s %s\n' "$2" "$3"; FAILED=1; fi
}

# in_backbone <commande sh> : exécute dans un conteneur curl sur soc_backbone, avec les variables de comptes de service
in_backbone() {
  docker run --rm --network soc_backbone \
    -e WAZUH_SVC_USER -e WAZUH_SVC_PASSWORD -e THEHIVE_API_KEY_SHUFFLE -e THEHIVE_API_KEY_LLM \
    --entrypoint sh "$CURL_IMAGE" -c "$1" 2>/dev/null
}

echo "== Résolution DNS sur soc_backbone (depuis $CURL_IMAGE)"
for name in wazuh.manager thehive shuffle-backend shuffle-orborus; do
  ip="$(in_backbone "getent hosts $name | awk '{print \$1; exit}'")"
  if [ -n "$ip" ]; then result OK "DNS $name" "-> $ip"; else result KO "DNS $name" "non résolu"; fi
done
# Contrôle : thehive-nginx n'est pas sur soc_backbone (CLAUDE.md 2.2), il ne doit PAS se résoudre
ip="$(in_backbone "getent hosts thehive-nginx | awk '{print \$1; exit}'")"
if [ -z "$ip" ]; then result OK "DNS thehive-nginx (contrôle : KO attendu)" "non résolu, comme prévu"; else result KO "DNS thehive-nginx (contrôle : KO attendu)" "résolu ($ip) : isolement rompu"; fi

echo "== Shuffle -> API Wazuh"
code="$(in_backbone "curl -sk -o /dev/null -w '%{http_code}' https://wazuh.manager:$WPORT/")"
if [ "$code" = 401 ]; then result OK "https://wazuh.manager:$WPORT sans jeton (401 attendu)" "HTTP $code"; else result KO "https://wazuh.manager:$WPORT sans jeton (401 attendu)" "HTTP $code"; fi
out="$(in_backbone "curl -sk -u \"\$WAZUH_SVC_USER:\$WAZUH_SVC_PASSWORD\" -X POST -w ' HTTP %{http_code}' 'https://wazuh.manager:$WPORT/security/user/authenticate?raw=true'")"
code="${out##* HTTP }"; tok="${out% HTTP *}"
if [ "$code" = 200 ] && [ "${#tok}" -gt 100 ]; then result OK "jeton JWT Wazuh avec $WAZUH_SVC_USER (mot de passe)" "HTTP $code, jeton de ${#tok} caractères"
else result KO "jeton JWT Wazuh avec $WAZUH_SVC_USER (mot de passe)" "HTTP $code"; fi
if [ "$code" = 200 ]; then
  code="$(TOK="$tok" docker run --rm --network soc_backbone -e TOK --entrypoint sh "$CURL_IMAGE" -c \
    "curl -sk -o /dev/null -w '%{http_code}' -H \"Authorization: Bearer \$TOK\" 'https://wazuh.manager:$WPORT/agents?limit=1'" 2>/dev/null)"
  if [ "$code" = 200 ]; then result OK "GET /agents avec le jeton de $WAZUH_SVC_USER" "HTTP $code"; else result KO "GET /agents avec le jeton de $WAZUH_SVC_USER" "HTTP $code"; fi
fi

echo "== Shuffle -> TheHive (HTTP, API v1)"
code="$(in_backbone "curl -s -o /dev/null -w '%{http_code}' http://thehive:9000$CTX/api/status")"
if [ "$code" = 200 ]; then result OK "http://thehive:9000$CTX/api/status" "HTTP $code"; else result KO "http://thehive:9000$CTX/api/status" "HTTP $code"; fi
for pair in "svc-shuffle:THEHIVE_API_KEY_SHUFFLE" "svc-llm:THEHIVE_API_KEY_LLM"; do
  name="${pair%%:*}" var="${pair##*:}"
  out="$(in_backbone "curl -s -H \"Authorization: Bearer \$$var\" -w ' HTTP %{http_code}' http://thehive:9000$CTX/api/v1/user/current")"
  code="${out##* HTTP }"
  login="$(printf '%s' "${out% HTTP *}" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("login","?"), d.get("type","?"))' 2>/dev/null)"
  if [ "$code" = 200 ]; then result OK "GET $CTX/api/v1/user/current avec la clé de $name" "HTTP $code ($login)"; else result KO "GET $CTX/api/v1/user/current avec la clé de $name" "HTTP $code"; fi
done

echo "== Wazuh Manager -> backend Shuffle (URL de webhook interne)"
wm() { docker exec wazuh.manager curl -s -o /dev/null -w '%{http_code}' "$@" 2>/dev/null; }
code="$(wm http://shuffle-backend:5001/api/v1/_ah/health)"
if [ "$code" = 200 ]; then result OK "wazuh.manager -> http://shuffle-backend:5001/api/v1/_ah/health" "HTTP $code"; else result KO "wazuh.manager -> http://shuffle-backend:5001/api/v1/_ah/health" "HTTP $code"; fi
# Un webhook inexistant : toute réponse HTTP (4xx) prouve que l'URL de webhook est joignable ; 000 = pas de connexion
code="$(wm -X POST -H 'Content-Type: application/json' -d '{"test":"connectivity"}' http://shuffle-backend:5001/api/v1/hooks/webhook_00000000-0000-0000-0000-000000000000)"
if [ "$code" != 000 ] && [ -n "$code" ]; then result OK "wazuh.manager -> POST /api/v1/hooks/webhook_<id> (id inconnu)" "HTTP $code (joignable)"; else result KO "wazuh.manager -> POST /api/v1/hooks/webhook_<id>" "HTTP $code"; fi

echo "== Non-régression du trafic sortant (DOCKER-USER, incident du 22/09)"
# Cible externe stable, en HTTPS (le point qui avait cassé lors de l'incident) : GitHub.
EXT_URL="https://github.com/"
code="$(docker exec wazuh.manager curl -sk -o /dev/null -w '%{http_code}' --max-time 8 "$EXT_URL" 2>/dev/null)"
if [ "$code" = 200 ]; then
  result OK "wazuh.manager -> $EXT_URL (sortant)" "HTTP $code"
else
  result KO "wazuh.manager -> $EXT_URL (sortant)" "HTTP ${code:-000} — cause probable : une règle DOCKER-USER trop large bloque le trafic sortant (voir docs/upstream-notes.md §19 ; relancer scripts/apply-docker-user-fw.sh ou vérifier 'iptables -L DOCKER-USER -n -v')"
fi
code="$(docker exec shuffle-backend sh -c "wget -q -O /dev/null --timeout=8 '$EXT_URL' && echo 200 || echo 000")"
if [ "$code" = 200 ]; then
  result OK "shuffle-backend -> $EXT_URL (sortant)" "HTTP $code"
else
  result KO "shuffle-backend -> $EXT_URL (sortant)" "HTTP ${code:-000} — cause probable : une règle DOCKER-USER trop large bloque le trafic sortant (voir docs/upstream-notes.md §19 ; relancer scripts/apply-docker-user-fw.sh ou vérifier 'iptables -L DOCKER-USER -n -v')"
fi

echo
if [ "$FAILED" = 0 ]; then echo "Connectivité : tous les tests sont OK."; else echo "Connectivité : au moins un test est KO." >&2; fi
exit "$FAILED"
