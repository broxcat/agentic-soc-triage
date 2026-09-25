#!/usr/bin/env python3
"""Pilote Shuffle par son API pour le workflow "wazuh-to-thehive-test" (Wazuh NON branché).

  deploy                 crée ou met à jour le workflow (idempotent), applique l'authentification du webhook, affiche les URL
  test                   batterie de tests : sans token, mauvais token, token valide (201), doublon (400), erreur TheHive
  trigger [--no-token|--bad-token] [--id ID] [--payload FICHIER]   envoie le payload d'exemple (format réel de shuffle.py) sur le webhook
  results <execution_id> affiche le résultat d'une exécution (nœuds exécutés, issue)

Secrets (lus dans .env à l'exécution, jamais affichés) : SHUFFLE_API_KEY, THEHIVE_API_KEY_SHUFFLE, SHUFFLE_WEBHOOK_TOKEN
(ce dernier est généré par `openssl`-équivalent et ajouté à .env s'il est absent).
La clé TheHive et le token du webhook sont écrits dans la définition du workflow, donc stockés par Shuffle (jamais dans ce dépôt).
Accès : API de Shuffle par le frontend, https://localhost:3443 (certificat auto-signé). Variables : SHUFFLE_URL, THEHIVE_URL (test d'erreur).
"""
import json, os, secrets, ssl, sys, time, uuid, urllib.request, urllib.error

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
HERE = os.path.dirname(os.path.abspath(__file__))
# Phase 2B : WORKFLOW_NAME choisit le workflow piloté (défaut = celui de production) ; WITH_TRIAGE=1 ajoute l'appel au service de triage après la création
# d'alerte (nœud triage_call). Un workflow de STAGING (autre nom, autre webhook) permet de valider le branchement sans toucher à la production.
NAME = os.environ.get('WORKFLOW_NAME', 'wazuh-to-thehive-test')
WITH_TRIAGE = os.environ.get('WITH_TRIAGE', '') == '1'
TRIAGE_URL = os.environ.get('TRIAGE_URL', 'http://triage-agent:8080/triage')
BASE = os.environ.get('SHUFFLE_URL', 'https://localhost:3443')
# URL vue DEPUIS le contexte d'exécution des apps Shuffle (conteneurs sur shuffle_net + soc_backbone) : réseau interne, HTTP, contexte /thehive.
THEHIVE_URL = os.environ.get('THEHIVE_URL', 'http://thehive:9000/thehive/api/v1/alert')
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
ENV_PATH = os.path.join(ROOT, '.env')


def env(name, create_hex=False):
    for line in open(ENV_PATH, encoding='utf-8'):
        if line.startswith(name + '='):
            return line.split('=', 1)[1].rstrip('\n')
    if create_hex:
        val = secrets.token_hex(32)
        with open(ENV_PATH, 'a', encoding='utf-8') as f:
            f.write(f'\n# Token du webhook Shuffle {NAME} (en-tête Authorization: Bearer), généré par detection/soar/shuffle_workflow.py\n{name}={val}\n')
        print(f'[+] {name} généré et ajouté à .env')
        return val
    raise SystemExit(f'{name} absent de .env')


def api(method, path, body=None, auth=True, headers=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header('Content-Type', 'application/json')
    if auth:
        req.add_header('Authorization', 'Bearer ' + env('SHUFFLE_API_KEY'))
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            txt = r.read().decode()
            return r.status, (json.loads(txt) if txt.strip().startswith(('{', '[')) else txt)
    except urllib.error.HTTPError as e:
        txt = e.read().decode()
        try: return e.code, json.loads(txt)
        except Exception: return e.code, txt


def app_action(app_name, action_name):
    st, apps = api('GET', '/api/v1/apps')
    app = next(a for a in apps if a['name'] == app_name)
    return app, next(a for a in app['actions'] if a['name'] == action_name)


def make_action(app, tmpl, label, values, x, y, action_id=None):
    params = []
    for p in tmpl.get('parameters', []):
        q = dict(p); q['value'] = values.get(p['name'], p.get('value', '')); params.append(q)
    return {
        'app_name': app['name'], 'app_version': app['app_version'], 'app_id': app['id'], 'name': tmpl['name'], 'label': label,
        'id': action_id or str(uuid.uuid4()), 'environment': 'Shuffle', 'isStartNode': False, 'is_valid': True, 'errors': [], 'parameters': params,
        'position': {'x': x, 'y': y}, 'authentication_id': '', 'public': True, 'sharing': True,
        'execution_variable': {'description': '', 'id': '', 'name': '', 'value': ''}, 'generated': False, 'description': tmpl.get('description', ''),
        'category': '', 'category_label': [''], 'execution_delay': 0, 'parent_controlled': False, 'run_magic_input': False, 'run_magic_output': False,
        'source_execution': '', 'source_workflow': '', 'sub_action': False, 'suggestion': False, 'reference_url': '',
    }


def cond(source, op, dest, opposite=False):
    cid = str(uuid.uuid4())
    c = {'name': 'condition', 'value': op, 'id': cid}
    if opposite: c['configuration'] = True   # "Opposite" dans l'éditeur : négation de la condition
    return {'source': {'name': 'source', 'value': source, 'variant': 'STATIC_VALUE', 'action_field': '', 'id': cid}, 'condition': c,
            'destination': {'name': 'destination', 'value': dest, 'variant': 'STATIC_VALUE', 'action_field': '', 'id': cid}}


def branch(src, dst, conditions=None):
    return {'id': str(uuid.uuid4()), 'source_id': src, 'destination_id': dst, 'label': '', 'conditions': conditions or [], 'has_errors': False,
            'decorator': False, 'parent_controlled': False, 'source_parent': ''}


def build_definition(wf, webhook_token):
    """webhook (authentifié) -> thehive_create_alert (http POST) -> UNE de trois issues, selon le code HTTP de TheHive :
       201 -> outcome_created ; 400 "already exists" -> outcome_duplicate (cas connu) ; tout autre cas -> outcome_error (échec réel, fait échouer le run)."""
    http, post = app_action('http', 'POST')
    tools, repeat = app_action('Shuffle Tools', 'repeat_back_to_me')
    _, py = app_action('Shuffle Tools', 'execute_python')
    old_a = {a['label']: a['id'] for a in wf.get('actions') or []}      # idempotence : identifiants conservés
    trigger_id = (wf.get('triggers') or [{}])[0].get('id') or str(uuid.uuid4())
    S = '$thehive_create_alert'
    # Alerte TheHive v1 construite par le workflow À PARTIR DU PAYLOAD de l'intégration Wazuh ($exec = corps reçu) :
    #   title <- $exec.title (description de la règle) ; severity <- $exec.severity (1 <= niv. 4, 2 = 5-7, 3 >= 8, calculé par shuffle.py) ;
    #   sourceRef = "wazuh-" + $exec.id : id de l'alerte Wazuh (ex. 1790190911.1878944), unique et STABLE (même alerte renvoyée -> même sourceRef -> dédoublonnée).
    #   Piège Shuffle : une variable suivie d'un point ($exec.timestamp.) est lue comme un chemin de champ et remplacée par TOUT le payload ; jamais de point juste après une variable.
    #   description : uniquement des champs simples (numéros, noms), jamais full_log/all_fields (guillemets et retours à la ligne casseraient le JSON).
    body = ('{"title": "$exec.title", "description": "Alerte Wazuh $exec.id : regle $exec.rule_id (niveau $exec.all_fields.rule.level) sur l\'agent '
            '$exec.all_fields.agent.name (horodatage $exec.timestamp)", "type": "wazuh-alert", "source": "wazuh", "sourceRef": "wazuh-$exec.id", "severity": $exec.severity}')
    headers = 'Authorization: Bearer %s\nContent-Type: application/json' % env('THEHIVE_API_KEY_SHUFFLE')
    create = make_action(http, post, 'thehive_create_alert', {'url': THEHIVE_URL, 'body': body, 'headers': headers, 'verify': 'false', 'timeout': '20'},
                         400.0, 100.0, old_a.get('thehive_create_alert'))
    create['isStartNode'] = True
    created = make_action(tools, repeat, 'outcome_created', {'call': json.dumps({
        'outcome': 'created', 'http_status': S + '.status', 'alert_id': S + '.body._id', 'sourceRef': S + '.body.sourceRef'})}, 750.0, 0.0, old_a.get('outcome_created'))
    dup = make_action(tools, repeat, 'outcome_duplicate', {'call': json.dumps({
        'outcome': 'duplicate', 'http_status': S + '.status', 'message': S + '.body.message'})}, 750.0, 100.0, old_a.get('outcome_duplicate'))
    err = make_action(tools, py, 'outcome_error', {'code': 'raise Exception("thehive_create_alert : ni 201 ni 400 already exists, voir le resultat de thehive_create_alert")'},
                      750.0, 200.0, old_a.get('outcome_error'))
    triage = None
    if WITH_TRIAGE:
        # Le service ne reçoit QUE deux identifiants (id TheHive de l'alerte créée, id Wazuh) : il relit lui-même l'alerte dans l'indexer (source de confiance)
        # et vérifie que sourceRef == "wazuh-<id Wazuh>". Aucun contenu d'alerte ne transite par Shuffle vers le service. Réponse attendue : 202 (file d'attente).
        tbody = '{"thehive_alert_id": "' + S + '.body._id", "wazuh_alert_id": "$exec.id"}'
        theaders = 'Authorization: Bearer %s\nContent-Type: application/json' % env('TRIAGE_AGENT_TOKEN')
        triage = make_action(http, post, 'triage_call', {'url': TRIAGE_URL, 'body': tbody, 'headers': theaders, 'verify': 'false', 'timeout': '20'},
                             750.0, -100.0, old_a.get('triage_call'))
    trigger = {'app_name': 'Webhook', 'app_version': '1.0.0', 'name': 'Webhook', 'label': 'Webhook', 'id': trigger_id, 'type': 'TRIGGER',
               'trigger_type': 'WEBHOOK', 'status': 'uninitialized', 'environment': 'Shuffle', 'is_valid': True, 'errors': None,
               'description': 'Custom HTTP input trigger', 'position': {'x': 100.0, 'y': 100.0},
               'parameters': [{'name': 'url', 'value': ''}, {'name': 'tmp', 'value': ''},
                              {'name': 'auth_headers', 'value': 'Authorization=Bearer %s' % webhook_token},
                              {'name': 'custom_response_body', 'value': ''}, {'name': 'await_response', 'value': 'v1'}]}
    wf['actions'] = [create, created, dup, err] + ([triage] if triage else []); wf['triggers'] = [trigger]
    wf['branches'] = [
        branch(trigger_id, create['id']),
        branch(create['id'], created['id'], [cond(S + '.status', 'equals', '201')]),
        branch(create['id'], dup['id'], [cond(S + '.status', 'equals', '400'), cond(S + '.body.message', 'contains', 'already exists')]),
        branch(create['id'], err['id'], [cond(S + '.status', 'equals', '201', opposite=True), cond(S + '.body.message', 'contains', 'already exists', opposite=True)]),
    ]
    if triage:
        wf['branches'].append(branch(create['id'], triage['id'], [cond(S + '.status', 'equals', '201')]))      # uniquement si l'alerte vient d'être créée (pas sur doublon)
    wf['start'] = create['id']; wf['name'] = NAME
    wf['description'] = 'Test de la chaine Shuffle vers TheHive : webhook authentifie, verification du code HTTP, deduplication, sans Wazuh.'
    wf['is_valid'] = True
    wf.setdefault('configuration', {})['exit_on_error'] = True
    return wf, trigger_id, create['id']


def deploy():
    token = env('SHUFFLE_WEBHOOK_TOKEN', create_hex=True)
    st, wfs = api('GET', '/api/v1/workflows')
    existing = [w for w in wfs if w.get('name') == NAME]
    if existing:
        wid = existing[0]['id']; print('workflow existant :', wid)
    else:
        st, r = api('POST', '/api/v1/workflows', {'name': NAME, 'description': 'Test Shuffle vers TheHive'})
        if st != 200 or not isinstance(r, dict) or not r.get('id'):
            raise SystemExit(f'création refusée : HTTP {st} {str(r)[:300]}')
        wid = r['id']; print('workflow créé :', wid)
    st, wf = api('GET', f'/api/v1/workflows/{wid}')
    wf, trigger_id, start_id = build_definition(wf, token)
    st, r = api('PUT', f'/api/v1/workflows/{wid}', wf)
    print('sauvegarde du workflow : HTTP', st, (str(r)[:200] if st != 200 else 'OK'))
    hook = {'name': NAME, 'type': 'webhook', 'id': trigger_id, 'workflow': wid, 'start': start_id, 'environment': 'Shuffle',
            'auth': 'Authorization=Bearer %s' % token, 'custom_response': '', 'version': 'v1', 'version_timeout': 15}
    st, r = api('POST', '/api/v1/hooks/new', hook)
    print('démarrage du webhook (authentifié) : HTTP', st, str(r)[:120])
    st, wf = api('GET', f'/api/v1/workflows/{wid}')
    for t in wf['triggers']:
        if t['id'] == trigger_id:
            t['status'] = 'running'
            for p in t['parameters']:
                if p['name'] == 'url': p['value'] = f'{BASE}/api/v1/hooks/webhook_{trigger_id}'
                if p['name'] == 'tmp': p['value'] = f'webhook_{trigger_id}'
    st, r = api('PUT', f'/api/v1/workflows/{wid}', wf)
    print('workflow (webhook running) : HTTP', st)
    print(json.dumps({'workflow_id': wid, 'trigger_id': trigger_id, 'webhook_url_externe': f'{BASE}/api/v1/hooks/webhook_{trigger_id}',
                      'webhook_url_interne': f'http://shuffle-backend:5001/api/v1/hooks/webhook_{trigger_id}'}, indent=1))
    return wid, trigger_id


def find_ids():
    st, wfs = api('GET', '/api/v1/workflows')
    wf = next(w for w in wfs if w.get('name') == NAME)
    return wf['id'], wf['triggers'][0]['id']


def sample_payload(alert_id=None, path=None):
    p = json.load(open(path or os.path.join(HERE, 'sample-wazuh-payload.json'), encoding='utf-8'))
    if alert_id:
        p['id'] = alert_id; p['all_fields']['id'] = alert_id
    return p


def trigger(mode='token', alert_id=None, payload_file=None):
    wid, tid = find_ids()
    hdr = {}
    if mode == 'token': hdr['Authorization'] = 'Bearer ' + env('SHUFFLE_WEBHOOK_TOKEN')
    elif mode == 'bad': hdr['Authorization'] = 'Bearer ' + '0' * 64
    st, r = api('POST', f'/api/v1/hooks/webhook_{tid}', sample_payload(alert_id, payload_file), auth=False, headers=hdr)
    return st, r


def run_outcome(execution_id, wait=25):
    wid, _ = find_ids()
    for _ in range(wait):
        st, ex = api('GET', f'/api/v1/workflows/{wid}/executions')
        e = next((x for x in ex if x.get('execution_id') == execution_id), None) if isinstance(ex, list) else None
        if e and e.get('status') in ('FINISHED', 'ABORTED', 'FAILURE'): return e
        time.sleep(2)
    return e


def summarize(e):
    out = []
    for r in sorted((e or {}).get('results', []), key=lambda x: x.get('started_at', 0)):
        label = r['action']['label']; res = r.get('result')
        if label == 'thehive_create_alert':
            try: j = json.loads(res); out.append(f"{label}: HTTP {j.get('status')} {str(j.get('body'))[:110]}")
            except Exception: out.append(f'{label}: {str(res)[:110]}')
        else:
            out.append(f"{label}: {r.get('status')} {str(res)[:130]}")
    return out


def test():
    ts = int(time.time()); aid = f'test-{ts}'
    print(f'== 1. sans token ==');  st, r = trigger('none', aid); print('HTTP', st, r)
    print('== 2. mauvais token =='); st, r = trigger('bad', aid); print('HTTP', st, r)
    print(f'== 3. token valide, alerte id {aid} =='); st, r = trigger('token', aid); print('HTTP', st, r)
    e = run_outcome(r.get('execution_id')); print('run', e['execution_id'], e['status']); [print('  ', l) for l in summarize(e)]
    print(f'== 4. même alerte renvoyée (même id {aid}) : doublon ==');  st, r = trigger('token', aid); print('HTTP', st, r)
    e = run_outcome(r.get('execution_id')); print('run', e['execution_id'], e['status']); [print('  ', l) for l in summarize(e)]


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    a = sys.argv[2:]
    if cmd == 'deploy': deploy()
    elif cmd == 'test': test()
    elif cmd == 'trigger':
        mode = 'none' if '--no-token' in a else 'bad' if '--bad-token' in a else 'token'
        aid = a[a.index('--id') + 1] if '--id' in a else None
        pf = a[a.index('--payload') + 1] if '--payload' in a else None
        st, r = trigger(mode, aid, pf); print('HTTP', st, r)
    elif cmd == 'results':
        e = run_outcome(a[0]); print(e['status'] if e else None); [print(' ', l) for l in summarize(e)]
    else: print(__doc__)
