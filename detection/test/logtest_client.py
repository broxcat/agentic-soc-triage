#!/var/ossec/framework/python/bin/python3
"""Exécuté DANS le bac à sable : envoie chaque ligne de stdin (événement {"win":...}) à wazuh-logtest et
affiche une ligne JSON par événement (règle déclenchée, niveau, description, MITRE, alerte oui/non)."""
import json, sys
sys.path.insert(0, '/var/ossec/framework/scripts')
from wazuh_logtest import WazuhLogtest

lt = WazuhLogtest()   # location "stdin", format syslog : l'événement JSON est décodé par le décodeur json
token = None
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    reply = lt.process_log(line, token)
    token = reply['token']
    out = reply['output']
    rule = out.get('rule') or {}
    print(json.dumps({
        'decoder': (out.get('decoder') or {}).get('name'),
        'rule_id': rule.get('id'), 'level': rule.get('level'), 'description': rule.get('description'),
        'mitre': (rule.get('mitre') or {}).get('id'), 'alert': reply.get('alert', False),
    }, ensure_ascii=False))
lt.remove_last_session()
