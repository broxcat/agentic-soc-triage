#!/usr/bin/env python3
"""Vérification de bout en bout (étape 5) : pour chaque règle 100100-100114, relit ce qui s'est réellement produit depuis --since :
  alerte Wazuh (index wazuh-alerts-*) -> appel de l'intégration (integrations.log) -> run Shuffle (issue) -> alerte TheHive (par sourceRef wazuh-<id>).
Temps de détection : événement Windows (win.system.systemTime) -> alerte Wazuh (@timestamp) -> alerte TheHive (_createdAt).
Usage : detection/test/e2e_report.py --since 2026-09-23T20:23:00Z
Secrets lus dans .env à l'exécution, jamais affichés."""
import argparse, json, os, re, subprocess, sys, datetime as dt, urllib.request, ssl
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'detection', 'soar'))
import shuffle_workflow as sw


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


def parse(ts):
    ts = ts.replace('Z', '+00:00'); ts = re.sub(r'([+-]\d\d)(\d\d)$', r'\1:\2', ts)
    return dt.datetime.fromisoformat(ts)


def thehive(path, body=None):
    key = sw.env('THEHIVE_API_KEY_LLM'); port = sw.env('THEHIVE_HTTPS_PORT'); ctx = sw.env('THEHIVE_CONTEXT')
    req = urllib.request.Request(f'https://localhost:{port}{ctx}/api/v1{path}', data=None if body is None else json.dumps(body).encode(), method='POST' if body else 'GET')
    req.add_header('Authorization', 'Bearer ' + key); req.add_header('Content-Type', 'application/json')
    c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    return json.load(urllib.request.urlopen(req, context=c, timeout=30))


ap = argparse.ArgumentParser(); ap.add_argument('--since', required=True); a = ap.parse_args()
q = json.dumps({'size': 500, 'sort': [{'@timestamp': 'asc'}], 'query': {'bool': {'must': [
    {'term': {'rule.groups': 'soc_ai_agentic'}}, {'range': {'@timestamp': {'gte': a.since}}}]}}})
raw = subprocess.run(['docker', 'exec', '-i', 'wazuh.indexer', 'bash', '-c',
                      'curl -sk -u "$INDEXER_USERNAME:$INDEXER_PASSWORD" -H "Content-Type: application/json" -X POST "https://localhost:9200/wazuh-alerts-*/_search" -d @-'],
                     input=q, capture_output=True, text=True).stdout
alerts = [h['_source'] for h in json.loads(raw)['hits']['hits']]
log = sh("docker exec wazuh.manager cat /var/ossec/logs/integrations.log")
wid, _ = sw.find_ids()
st, ex = sw.api('GET', f'/api/v1/workflows/{wid}/executions')
runs = {}
for e in ex if isinstance(ex, list) else []:
    for r in e.get('results', []):
        if r['action']['label'].startswith('outcome_') and r.get('status') == 'SUCCESS':
            try: j = json.loads(r['result'])
            except Exception: j = {}
            runs[e['execution_id']] = (r['action']['label'], j.get('alert_id') or j.get('message', ''))
th = {a_['sourceRef']: a_ for a_ in thehive('/query', {'query': [{'_name': 'listAlert'}, {'_name': 'filter', '_like': {'_field': 'sourceRef', '_value': 'wazuh-*'}}]})}

print(f"{'règle':7} {'niv':3} {'alerte Wazuh':12} {'événement->alerte':17} {'intégration':11} {'Shuffle':17} {'TheHive':10} {'alerte->TheHive':15} description")
seen = {}
for al in alerts:
    rid = al['rule']['id']; aid = al['id']
    ev = al.get('data', {}).get('win', {}).get('system', {}).get('systemTime')
    d1 = f"{(parse(al['@timestamp']) - parse(ev)).total_seconds():.1f} s" if ev else '-'
    m = re.search(rf'alerte {re.escape(aid)} \(règle {rid}\) envoyée : HTTP 200 \{{"success": true, "execution_id": "([0-9a-f-]+)"', log)
    integ = 'OK (HTTP 200)' if m else ('ÉCHEC' if f'ÉCHEC alerte {aid}' in log else 'non appelée')
    sh_out = runs.get(m.group(1), ('?', ''))[0] if m else '-'
    t = th.get(f'wazuh-{aid}')
    d2 = f"{(dt.datetime.fromtimestamp(t['_createdAt']/1000, dt.timezone.utc) - parse(al['@timestamp'])).total_seconds():.1f} s" if t else '-'
    print(f"{rid:7} {al['rule']['level']:<3} {al['@timestamp'][11:19]:12} {d1:17} {integ:11} {sh_out:17} {(t['_id'] if t else 'ABSENTE'):10} {d2:15} {al['rule']['description'][:55]}")
    seen[rid] = seen.get(rid, 0) + 1
print('\nrègles déclenchées depuis', a.since, ':', dict(sorted(seen.items())))
print('règles 1001xx sans alerte :', sorted(set(str(i) for i in range(100100, 100115)) - set(seen)))
