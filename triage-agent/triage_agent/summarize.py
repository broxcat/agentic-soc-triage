"""Résumé COMPACT d'une alerte Wazuh : id, règle, niveau, horodatage et quelques champs clés, jamais le JSON brut
(une alerte complète pèse 1,7 à 4,4 K tokens ; dix alertes liées dépasseraient le budget du contexte de 32 768 tokens).

Particularités des données Wazuh (eventchannel) traitées ici :
  - les backslashes des chemins sont DOUBLÉS (C:\\\\Windows...) ; les guillemets échappés (\\") ; `&` encodé `&amp;` ;
  - le canal Defender a des noms de champs À ESPACE : 'threat Name', 'action Name', 'action ID', 'detection ID', 'process Name'... (pas de camelCase) ;
  - 1102 et 104 n'ont pas `eventdata` : leurs champs sont sous `win.logFileCleared`.
Hygiène d'injection (CLAUDE.md §5) : toute valeur est traitée comme une DONNÉE non fiable : caractères de contrôle supprimés, longueur bornée,
séquences `<<<` / `>>>` neutralisées pour qu'un champ d'alerte ne puisse pas refermer le bloc délimité du prompt (étape 4)."""
import html
import re

CHANNELS = {
    'Microsoft-Windows-Sysmon/Operational': 'Sysmon',
    'Security': 'Security',
    'System': 'System',
    'Application': 'Application',
    'Microsoft-Windows-PowerShell/Operational': 'PowerShell',
    'Microsoft-Windows-Windows Defender/Operational': 'Defender',
}
DEFENDER_IDS = {'1116', '1117', '1118', '1119', '1121', '5013'}
CONTAINED_ACTIONS = {'remove', 'quarantine', 'clean', 'block'}     # mêmes libellés que la règle 100110 (Remove et Quarantine observés)

# eventID -> champs clés (nom réel du champ dans win.eventdata, nom court dans le résumé, longueur maximale)
SYSMON_FIELDS = {
    '1': [('image', 'image', 120), ('originalFileName', 'orig_name', 40), ('commandLine', 'cmd', 320), ('parentImage', 'parent', 120),
          ('parentCommandLine', 'parent_cmd', 160), ('user', 'user', 60), ('integrityLevel', 'integrity', 12)],
    '3': [('image', 'image', 120), ('destinationIp', 'dst_ip', 45), ('destinationPort', 'dst_port', 6), ('destinationHostname', 'dst_host', 80), ('user', 'user', 60)],
    '10': [('sourceImage', 'source', 120), ('targetImage', 'target', 120), ('grantedAccess', 'access', 12)],
    '11': [('image', 'image', 120), ('targetFilename', 'file', 160)],
    '13': [('image', 'image', 120), ('eventType', 'type', 20), ('targetObject', 'key', 200), ('details', 'value', 120)],
    '22': [('image', 'image', 120), ('queryName', 'query', 100)],
}
SECURITY_FIELDS = [('targetUserName', 'target_user', 60), ('subjectUserName', 'by', 60), ('memberSid', 'member_sid', 60), ('targetSid', 'target_sid', 60),
                   ('taskName', 'task', 80), ('targetDomainName', 'target_domain', 40)]
DEFENDER_FIELDS = [('threat Name', 'threat', 80), ('severity Name', 'severity', 16), ('category Name', 'category', 30), ('action Name', 'action', 24),
                   ('action ID', 'action_id', 4), ('process Name', 'process', 120), ('path', 'path', 200), ('detection ID', 'detection_id', 40),
                   ('detection User', 'detection_user', 50)]


def clean(value, max_len=200):
    """Normalise une valeur d'alerte en texte court sur une ligne, sûr à insérer comme donnée."""
    s = html.unescape(str(value))
    s = re.sub(r'[\x00-\x1f\x7f]+', ' ', s)              # contrôles, retours à la ligne
    s = s.replace('\\\\', '\\').replace('\\"', "'").replace('"', "'")   # backslashes doublés -> simples ; guillemets -> apostrophes
    s = s.replace('<<<', '<<').replace('>>>', '>>')       # neutralise les marqueurs de délimiteur du prompt
    s = re.sub(r'\s+', ' ', s).strip()
    return s if len(s) <= max_len else s[:max_len - 1] + '…'


def basename(path):
    return re.split(r'[\\/]', clean(path, 400))[-1].lower()


def source_of(win):
    sy = win.get('system', {}) if win else {}
    return f"{CHANNELS.get(sy.get('channel'), (sy.get('channel') or '?')[:20])} win_event_id={sy.get('eventID', '?')}"


def key_fields(alert):
    """Champs clés selon le type d'événement ; {} si l'alerte n'est pas un événement Windows."""
    win = (alert.get('data') or {}).get('win')
    if not win:
        return {}
    sy = win.get('system', {})
    eid, chan = str(sy.get('eventID', '')), sy.get('channel', '')
    ed = win.get('eventdata') or {}
    if 'logFileCleared' in win:
        ed, spec = win['logFileCleared'], [('subjectUserName', 'by', 60), ('subjectDomainName', 'domain', 40), ('channel', 'cleared_log', 40)]
    elif chan == 'Microsoft-Windows-Windows Defender/Operational':
        spec = DEFENDER_FIELDS
    elif chan == 'Microsoft-Windows-Sysmon/Operational':
        spec = SYSMON_FIELDS.get(eid, [('image', 'image', 120)])
    elif chan == 'Security':
        spec = SECURITY_FIELDS
    elif chan == 'Microsoft-Windows-PowerShell/Operational':
        spec = [('scriptBlockText', 'script', 320)]
    else:
        spec = [(k, k, 80) for k in list(ed)[:6]]
    out = {}
    for src, short, n in spec:
        v = ed.get(src)
        if v not in (None, '', '-'):
            out[short] = clean(v, n)
    if 'hashes' in ed and eid == '1':                       # SHA256 seulement (les autres empreintes n'apportent rien)
        m = re.search(r'SHA256=([0-9A-Fa-f]{64})', str(ed['hashes']))
        if m:
            out['sha256'] = m.group(1).lower()
    return out


def summarize(alert):
    """Résumé compact d'une alerte Wazuh (format `alerts.json` ou `_source` de l'index)."""
    rule = alert.get('rule', {})
    win = (alert.get('data') or {}).get('win')
    return {
        'id': alert.get('id'),
        'time': alert.get('timestamp') or alert.get('@timestamp'),
        'rule_id': str(rule.get('id')),
        'level': rule.get('level'),
        'description': clean(rule.get('description', ''), 140),
        'source': source_of(win) if win else 'non-windows',
        'fields': key_fields(alert),
    }


def render_line(s):
    """Une ligne de texte par alerte : `[HH:MM:SSZ] règle id Lniveau "description" | Source/eventID | clé="valeur" ...`."""
    t = str(s.get('time') or '')
    hhmmss = t[11:19] + 'Z' if len(t) >= 19 else t
    kv = ' '.join(f'{k}="{v}"' for k, v in s['fields'].items())
    return f"[{hhmmss}] rule {s['rule_id']} L{s['level']} \"{s['description']}\" | {s['source']} | wazuh_alert_id={s['id']} {kv}".rstrip()
