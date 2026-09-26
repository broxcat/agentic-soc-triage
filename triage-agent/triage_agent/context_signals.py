"""Signaux de CONTEXTE calculés par le service (jamais par le modèle) et fournis comme FAITS dans le bloc de données délimité :

  1. DISCOVERY CONTEXT : pour une alerte de découverte (règles du groupe `discovery` de soc_ai_agentic), quelle est l'ampleur de la découverte autour d'elle ?
       isolated : une seule technique de découverte (même famille de règles), aucune autre détection du projet dans la fenêtre  -> signal FAIBLE en faveur d'une activité de routine
       burst    : plusieurs techniques de découverte distinctes rapprochées, sans autre détection                                   -> signal FORT contre la routine
       chain    : au moins une autre détection du projet (persistance, exécution, identifiants...) dans la fenêtre                  -> signal FORT
     Fenêtre : +/- 10 min autour de l'alerte, même agent. LIMITE : le triage a lieu ~45 s après l'alerte ; les événements plus tardifs ne sont pas vus.
     Le texte fourni ne contient QUE des compteurs, des identifiants de règles du projet et des noms fixes : aucun texte d'alerte voisine (rien d'attaquant).
  2. PARENT CONTEXT : le processus parent correspond-il à un outil connu et légitime de la liste tenue par le SOC (known_parents.json) ? Signal sur l'IDENTITÉ du parent seulement.
Aucun de ces signaux ne force un verdict : ils informent le modèle ; la politique en code et la garde d'injection s'appliquent inchangées.
"""
import datetime as dt
import json
import os
import re

WINDOW_MIN = 10
FAMILY_NAMES = {'100120': 'system information discovery', '100121': 'local account enumeration', '100122': 'network configuration discovery'}


def _time(a):
    s = str(a.get('timestamp') or a.get('@timestamp')).replace('Z', '+00:00')
    return dt.datetime.fromisoformat(re.sub(r'([+-]\d\d)(\d\d)$', r'\1:\2', s))


def is_discovery(alert):
    g = (alert.get('rule') or {}).get('groups') or []
    return 'discovery' in g and 'soc_ai_agentic' in g


def fetch_neighbors(ix, alert, window_min=WINDOW_MIN):
    """Alertes du projet (groupe soc_ai_agentic) du même agent dans +/- window_min, hors l'alerte elle-même. Champs minimaux : id, règle, niveau, groupes."""
    t = _time(alert)
    r = ix.search({'size': 300, 'sort': [{'@timestamp': 'asc'}], '_source': ['id', 'timestamp', 'rule.id', 'rule.level', 'rule.groups'],
                   'query': {'bool': {'filter': [{'term': {'agent.id': alert['agent']['id']}}, {'term': {'rule.groups': 'soc_ai_agentic'}},
                                                 {'range': {'@timestamp': {'gte': (t - dt.timedelta(minutes=window_min)).astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z'),
                                                                           'lte': (t + dt.timedelta(minutes=window_min)).astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')}}}],
                                       'must_not': [{'term': {'id': alert['id']}}]}}})
    return [h['_source'] for h in r['hits']['hits']]


def discovery_context(alert, neighbors):
    """Classification déterministe. Retourne None si l'alerte n'est pas une alerte de découverte du projet."""
    if not is_discovery(alert):
        return None
    me = str(alert['rule']['id'])
    disc = [n for n in neighbors if is_discovery(n)]
    other = [n for n in neighbors if not is_discovery(n)]
    families = sorted({me} | {str(n['rule']['id']) for n in disc})
    same = sum(1 for n in disc if str(n['rule']['id']) == me)
    kind = 'chain' if other else ('burst' if len(families) >= 2 else 'isolated')
    return {'classification': kind, 'families': families, 'same_family_alerts': same, 'other_family_alerts': len(disc) - same,
            'other_detections': sorted({str(n['rule']['id']) for n in other}), 'other_detection_count': len(other), 'window_min': WINDOW_MIN}


def render_discovery(c):
    fam = ', '.join(f"{i} ({FAMILY_NAMES.get(i, 'discovery')})" for i in c['families'])
    lines = [f"DISCOVERY CONTEXT (computed by the service from the Wazuh index; same agent, +/-{c['window_min']} min around this alert; counts and rule ids only; events arriving after triage started are not included):",
             f"  classification: {c['classification']}",
             f"  distinct discovery techniques in the window, including this alert: {len(c['families'])} [{fam}]",
             f"  other discovery alerts in the window: {c['same_family_alerts']} of the same technique, {c['other_family_alerts']} of other techniques",
             f"  other detections of the project in the window (not discovery): {c['other_detection_count']}" + (f" [rule ids: {', '.join(c['other_detections'])}]" if c['other_detections'] else '')]
    return lines


_DEFAULT = os.path.join(os.path.dirname(__file__), 'known_parents.json')


def load_known_parents(path=None):
    with open(path or os.environ.get('TRIAGE_KNOWN_PARENTS_FILE') or _DEFAULT, encoding='utf-8') as f:
        return [p for p in json.load(f)['parents'] if p.get('enabled')]


def parent_signal(alert, parents=None):
    """Entrée de la liste dont le CHEMIN COMPLET du parent (et l'utilisateur du parent, s'il est renseigné) correspond ; sinon None."""
    ed = (((alert.get('data') or {}).get('win') or {}).get('eventdata')) or {}
    image = str(ed.get('parentImage', '')).replace('\\\\', '\\')
    user = str(ed.get('parentUser', '')).replace('\\\\', '\\')
    for p in (parents if parents is not None else load_known_parents()):
        if re.search(p['parent_image_regex'], image) and (not p.get('parent_user_regex') or re.search(p['parent_user_regex'], user)):
            return p
    return None


def render_parent(p):
    return ["PARENT CONTEXT (from the SOC-maintained known-parent list; matched on the parent's full path and user):",
            f"  the parent process matches the known tool '{p['name']}'. Note: {p.get('note', '')}",
            "  This is a signal about the parent's identity only; it does not prove that this specific command is legitimate."]
