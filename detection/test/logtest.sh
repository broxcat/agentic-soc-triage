#!/usr/bin/env bash
# Teste des règles Wazuh sur des événements EventChannel du corpus, HORS production.
#
# Pourquoi un bac à sable : wazuh-logtest ne sait pas traiter un événement EventChannel (issue wazuh/wazuh#13715 ;
# avec l'entrée {"win":...} le décodeur est "json", et la règle de base 60000 exige decoded_as=windows_eventchannel,
# donc aucune règle Windows/Sysmon n'est évaluée). Contournement communautaire : dans une COPIE du ruleset, la règle 60000
# passe en decoded_as=json (et perd <category>ossec</category>). Fait ici dans un conteneur jetable, sans réseau ni port publié :
# jamais dans le manager de production (où cette modification désactiverait tout le ruleset Windows).
# Fidélité vérifiée le 23/09 : sur un événement réel, le bac à sable donne la même règle que la production (92027, niv. 4).
#
# Usage : detection/test/logtest.sh [-v] [-r] fichier_corpus.json...     (-v : trace des règles essayées ; -r : recrée le bac à sable)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
SBX="wazuh-logtest-sandbox"
IMG="wazuh/wazuh-manager:$(grep -E '^WAZUH_VERSION=' .env | cut -d= -f2-)"
LOCAL_RULES="wazuh/config/rules/local_rules.xml"   # chemin définitif à confirmer à l'étape 4
VERBOSE=0; RECREATE=0
while getopts "vr" o; do case $o in v) VERBOSE=1;; r) RECREATE=1;; *) exit 2;; esac; done
shift $((OPTIND-1))
[ "$#" -ge 1 ] || { echo "Usage : $0 [-v] [-r] corpus.json..." >&2; exit 2; }

start_sandbox() {
  local tmp; tmp="$(mktemp -d)"
  # Règle de base extraite de l'IMAGE (pas du manager en marche), puis patchée : exactement un remplacement attendu
  docker run --rm --entrypoint cat "$IMG" /var/ossec/ruleset/rules/0575-win-base_rules.xml > "$tmp/0575.orig"
  python3 - "$tmp" <<'PY'
import sys
t = sys.argv[1]
s = open(f'{t}/0575.orig', encoding='utf-8').read()
old = '    <category>ossec</category>\n    <decoded_as>windows_eventchannel</decoded_as>\n'
assert s.count(old) == 1, "motif de la règle 60000 introuvable : version de Wazuh différente ?"
open(f'{t}/0575.patched', 'w', encoding='utf-8').write(s.replace(old, '    <decoded_as>json</decoded_as>\n'))
PY
  # Certificats jetables (filebeat de l'image exige des fichiers présents ; le bac à sable n'a aucun réseau)
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/k.pem" -out "$tmp/c.pem" -days 1 -subj "/CN=sandbox" 2>/dev/null
  chmod 644 "$tmp/k.pem" "$tmp/c.pem"
  docker rm -f "$SBX" >/dev/null 2>&1 || true
  docker run -d --name "$SBX" --network none -m 2g --cpus 1 --label purpose=logtest-sandbox \
    -e INDEXER_URL='"https://127.0.0.1:9200"' -e INDEXER_USERNAME=x -e INDEXER_PASSWORD=x -e API_USERNAME=x -e API_PASSWORD='Xxxxxxxx1!' \
    -e FILEBEAT_SSL_VERIFICATION_MODE=none -e SSL_CERTIFICATE_AUTHORITIES=/etc/ssl/c.pem -e SSL_CERTIFICATE=/etc/ssl/c.pem -e SSL_KEY=/etc/ssl/k.pem \
    -v "$tmp/c.pem:/etc/ssl/c.pem:ro" -v "$tmp/k.pem:/etc/ssl/k.pem:ro" \
    -v "$ROOT/wazuh/config/wazuh_cluster/wazuh_manager.conf:/wazuh-config-mount/etc/ossec.conf:ro" \
    -v "$tmp/0575.patched:/wazuh-config-mount/ruleset/rules/0575-win-base_rules.xml:ro" \
    "$IMG" >/dev/null
  for _ in $(seq 1 40); do docker exec "$SBX" test -S /var/ossec/queue/sockets/logtest 2>/dev/null && return 0; sleep 3; done
  echo "Bac à sable : socket logtest absent après 120 s" >&2; exit 1
}

[ "$RECREATE" = 1 ] && docker rm -f "$SBX" >/dev/null 2>&1 || true
if [ "$(docker inspect -f '{{.State.Running}}' "$SBX" 2>/dev/null || echo false)" != true ]; then
  docker rm -f "$SBX" >/dev/null 2>&1 || true
  start_sandbox
fi

# Règles locales sous test : copiées à chaud (chaque session logtest relit les règles sur disque, sans redémarrage)
if [ -f "$LOCAL_RULES" ]; then docker cp "$LOCAL_RULES" "$SBX:/var/ossec/etc/rules/local_rules.xml" >/dev/null; fi

docker cp "$ROOT/detection/test/logtest_client.py" "$SBX:/tmp/logtest_client.py" >/dev/null
for f in "$@"; do
  # Fichier corpus (document d'alerte) -> événement tel que décodé : {"win": data.win}
  ev="$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(json.dumps({'win': d['data']['win']}, ensure_ascii=False, separators=(',',':')))" "$f")"
  printf '%s\n' "$ev" | docker exec -i "$SBX" sh -c 'cat > /tmp/ev.txt'
  res="$(docker exec "$SBX" sh -c '(cat /tmp/ev.txt; sleep 1) | /var/ossec/framework/python/bin/python3 /tmp/logtest_client.py')"
  printf '%-58s %s\n' "$(basename "$f")" "$(python3 -c "
import json,sys
r=json.loads(sys.stdin.read())
print('rule=%s niv=%s alert=%s mitre=%s | %s' % (r['rule_id'],r['level'],r['alert'],r['mitre'],(r['description'] or '')[:60]))" <<< "$res")"
  if [ "$VERBOSE" = 1 ]; then
    docker exec "$SBX" sh -c '(cat /tmp/ev.txt; sleep 2) | /var/ossec/bin/wazuh-logtest -v 2>&1' | grep -E 'Trying rule|\*Rule|Phase 3' | sed 's/^/    /'
  fi
done
