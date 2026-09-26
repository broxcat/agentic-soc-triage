"""Enrichissement d'une alerte Wazuh : alertes RÉELLEMENT corrélées (pas la simple coprésence dans une fenêtre) et lien Defender.

Sortie structurée (`Enricher.enrich`) puis texte compact borné en tokens (`render_text`). AUCUN JSON brut n'est jamais renvoyé : uniquement des résumés
(`summarize.summarize`). Budget : contexte 32 768 tokens ; prompt système ~1 K + alerte <= ~4,5 K + enrichissement <= 12 K + sortie ~1 K.
Estimation de tokens : 2,0 caractères par token, volontairement prudent : ratio réel mesuré avec le tokenizer de qwen3-coder:30b = 2,4 sur du JSON d'alerte
(docs/upstream-notes.md §45) mais 2,14 sur ce texte d'enrichissement (beaucoup de chemins, GUID et SID).

Corrélation (étape 4bis, calibration) : une alerte n'est « liée » que s'il existe un LIEN VÉRIFIABLE dans les données :
  - même processus (`processGuid`, `sourceProcessGUID`), ancêtre (chaîne `parentProcessGuid`) ou descendant, jusqu'à MAX_DEPTH niveaux ;
  - même fichier : une alerte qui mentionne le même nom de fichier de script/charge (hors exécutables système) que l'alerte ou que la détection Defender ;
  - Defender : lien CERTAIN par `detection ID` si l'alerte est elle-même un événement Defender ; pour une alerte Sysmon/Security, lien HEURISTIQUE `path` seulement
    (le nom de fichier de la détection figure dans la ligne de commande de l'alerte ou d'un processus de sa chaîne). Le simple voisinage dans le temps ne crée AUCUN lien.
Les autres alertes de la fenêtre ne sont que COMPTÉES (« non corrélées »), sans détail, pour ne pas induire le modèle.
"""
import datetime as dt
import html
import os
import re

from . import context_signals as cs
from .fields import alert_fields, details_lines
from .summarize import (CONTAINED_ACTIONS, DEFENDER_IDS, basename, clean, render_line, summarize)

CHARS_PER_TOKEN = 2.0          # prudent : mesuré 2,14 caractères/token sur un enrichissement réel (chemins, GUID, SID), 2,4 sur du JSON d'alerte
MAX_VERDICTS = 3
MAX_DEPTH = 3                  # niveaux d'ancêtres et de descendants suivis
DEFAULT_WINDOW_MIN = 3         # fenêtre par défaut (était 10 min) : une chaîne d'attaque Atomic/LOLBin tient en quelques secondes
SOURCE_FIELDS = ['id', '@timestamp', 'timestamp', 'rule.id', 'rule.level', 'rule.description', 'rule.groups', 'agent.id', 'agent.name', 'data.win']
DEFENDER_CHANNEL = 'Microsoft-Windows-Windows Defender/Operational'
# noms de fichiers de charge utile / script (jamais .exe ni .dll : cmd.exe, powershell.exe, scrobj.dll apparaissent partout et créeraient de faux liens)
FILE_RE = re.compile(r'[\w.\-]{3,}\.(?:sct|ps1|js|hta|txt|bat|cmd|vbs|dmp|lnk|scr|com|xsl|jse|vbe|wsf)\b', re.I)
OWN_KEYS = ('processGuid', 'sourceProcessGUID')       # processus qui AGIT (Sysmon 1/11/13... ; Sysmon 10 : source)
PARENT_KEYS = ('parentProcessGuid',)
TEXT_KEYS = ('image', 'commandLine', 'parentCommandLine', 'targetFilename', 'details', 'scriptBlockText')


def parse_time(s):
    s = str(s).replace('Z', '+00:00')
    s = re.sub(r'([+-]\d\d)(\d\d)$', r'\1:\2', s)
    return dt.datetime.fromisoformat(s)


def iso(t):
    return t.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')


def est_tokens(text):
    return int(len(text) / CHARS_PER_TOKEN) + 1


def defender_of(alert):
    """Champs Defender bruts d'une alerte (eventdata du canal Defender), ou None."""
    win = (alert.get('data') or {}).get('win') or {}
    if win.get('system', {}).get('channel') != DEFENDER_CHANNEL:
        return None
    return win.get('eventdata') or {}


def verdict_from_events(events):
    """Regroupe des alertes Defender de MÊME `detection ID` en un verdict : détection (1116) puis action (1117)."""
    evs = sorted(events, key=lambda a: parse_time(a.get('timestamp') or a['@timestamp']))
    rows, final, first = [], None, None
    for a in evs:
        ed = defender_of(a) or {}
        first = first or ed
        eid = str((a['data']['win'].get('system') or {}).get('eventID'))
        act = ed.get('action Name')
        rows.append({'time': (a.get('timestamp') or a['@timestamp'])[11:19] + 'Z', 'event': eid, 'rule': str(a['rule']['id']), 'action': clean(act, 24) if act else None,
                     'action_id': ed.get('action ID')})
        if eid in ('1117', '1118', '1119') and act:
            final = act
    if final is None:
        status = 'pending_no_action_event'                       # détection vue, pas (encore) d'événement d'action
    else:
        status = 'contained' if final.lower() in CONTAINED_ACTIONS else 'not_contained'
    return {'detection_id': clean(first.get('detection ID', ''), 40), 'threat': clean(first.get('threat Name', ''), 80), 'severity': clean(first.get('severity Name', ''), 16),
            'process': clean(first.get('process Name', ''), 120), 'path': clean(first.get('path', ''), 200), 'events': rows,
            'final_action': clean(final, 24) if final else None, 'status': status}


def _ed(a):
    return ((a.get('data') or {}).get('win') or {}).get('eventdata') or {}


def own_guids(a):
    return {_ed(a)[k] for k in OWN_KEYS if _ed(a).get(k)}


def parent_guids(a):
    return {_ed(a)[k] for k in PARENT_KEYS if _ed(a).get(k)}


def file_names(a):
    """Noms de fichiers de script/charge cités par une alerte (minuscules)."""
    ed = _ed(a)
    return {m.lower() for k in TEXT_KEYS for m in FILE_RE.findall(html.unescape(str(ed.get(k, ''))))}


def process_chain(seed, docs):
    """Ancêtres et descendants (au plus MAX_DEPTH niveaux) du/des processus `seed`, d'après les événements `docs` (alerte incluse).
    Les frères et les cousins ne sont PAS suivis. Retourne (ancêtres, descendants)."""
    anc, desc, cur = set(), set(), set(seed)
    for _ in range(MAX_DEPTH):
        nxt = set()
        for d in docs:
            if own_guids(d) & cur:
                nxt |= parent_guids(d)
        nxt -= set(seed) | anc
        if not nxt:
            break
        anc |= nxt; cur = nxt
    cur = set(seed)
    for _ in range(MAX_DEPTH):
        nxt = set()
        for d in docs:
            if parent_guids(d) & cur:
                nxt |= own_guids(d)
        nxt -= set(seed) | desc
        if not nxt:
            break
        desc |= nxt; cur = nxt
    return anc, desc


class Enricher:
    def __init__(self, indexer, window_minutes=DEFAULT_WINDOW_MIN, max_items=25):
        self.ix, self.window, self.max_items = indexer, window_minutes, max_items

    # -- lecture -----------------------------------------------------------------------------------------------------------------------
    def _window_query(self, alert, size=500):
        t = parse_time(alert.get('timestamp') or alert['@timestamp'])
        flt = [{'term': {'agent.id': alert['agent']['id']}},
               {'range': {'@timestamp': {'gte': iso(t - dt.timedelta(minutes=self.window)), 'lte': iso(t + dt.timedelta(minutes=self.window))}}}]
        return {'size': size, 'track_total_hits': True, 'sort': [{'@timestamp': 'asc'}], '_source': SOURCE_FIELDS,
                'query': {'bool': {'filter': flt, 'must_not': [{'term': {'id': alert['id']}}]}}}

    def fetch_alert(self, alert_id):
        r = self.ix.search({'size': 1, 'query': {'term': {'id': alert_id}}})['hits']['hits']
        return r[0]['_source'] if r else None

    def _defender_events_by_id(self, detection_id):
        r = self.ix.search({'size': 50, 'sort': [{'@timestamp': 'asc'}], '_source': SOURCE_FIELDS,
                            'query': {'term': {'data.win.eventdata.detection ID': detection_id}}})
        return [h['_source'] for h in r['hits']['hits']]

    # -- enrichissement ----------------------------------------------------------------------------------------------------------------
    def enrich(self, alert):
        anchor = summarize(alert)
        own = defender_of(alert)
        r = self.ix.search(self._window_query(alert))
        matched = r['hits']['total']['value']
        docs = [h['_source'] for h in r['hits']['hits']]
        is_def = lambda a: defender_of(a) is not None
        sysdocs = [a for a in docs if not is_def(a)]
        verdicts, rel = [], {}                                   # rel : id -> (doc, relation)
        # 1. lien Defender certain (l'alerte EST un événement Defender)
        seed_names = set()
        if own is not None and own.get('detection ID'):
            evs = self._defender_events_by_id(own['detection ID'])
            if not any(e.get('id') == alert.get('id') for e in evs):
                evs.append(alert)
            v = verdict_from_events(evs); v['link'] = {'by': 'detection ID', 'certain': True}
            verdicts.append(v)
            if v['path']:
                seed_names = {n for n in FILE_RE.findall(v['path'])}
                seed_names = {n.lower() for n in seed_names}
        else:
            seed_names = file_names(alert)
        # 2. amorces : processus de l'alerte, ou processus des alertes qui citent le même fichier
        seed = own_guids(alert)
        if seed_names:
            for a in sysdocs:
                if file_names(a) & seed_names:
                    rel[a['id']] = (a, 'same_file')
                    if own is not None:
                        seed |= own_guids(a)                    # alerte Defender : le processus qui a écrit/cité le fichier devient l'amorce de la chaîne
        anc, desc = process_chain(seed, sysdocs + [alert])
        for a in sysdocs:
            g = own_guids(a)
            relation = 'same_process' if g & own_guids(alert) else 'same_process_as_file_writer' if g & seed else 'ancestor' if g & anc else 'descendant' if g & desc else None
            if relation and a['id'] not in rel:                    # un lien par fichier déjà établi est conservé
                rel[a['id']] = (a, relation)
        # 3. lien Defender heuristique (alerte non Defender) : le nom de fichier de la détection figure dans l'alerte ou dans un processus de sa chaîne
        if own is None:
            chain_names = set(file_names(alert))
            for a, _ in rel.values():
                chain_names |= file_names(a)
            by_id = {}
            for a in docs:
                ed = defender_of(a)
                if ed is not None and str((a['data']['win'].get('system') or {}).get('eventID')) in DEFENDER_IDS and ed.get('detection ID'):
                    by_id.setdefault(ed['detection ID'], []).append(a)
            for did, evs in by_id.items():
                v = verdict_from_events(evs)
                m = FILE_RE.findall(v['path'] or '')
                if m and m[-1].lower() in chain_names:
                    v['link'] = {'by': 'path', 'certain': False}
                    verdicts.append(v)
            verdicts = verdicts[:MAX_VERDICTS]
        linked_def = {v['detection_id'] for v in verdicts}
        related_docs = [(a, why) for a, why in rel.values() if (defender_of(a) or {}).get('detection ID') not in linked_def]
        related_docs.sort(key=lambda x: parse_time(x[0].get('timestamp') or x[0]['@timestamp']))
        shown = related_docs[:self.max_items]
        related = []
        for a, why in shown:
            s = summarize(a); s['relation'] = why; related.append(s)
        def_linked_n = sum(1 for a in docs if (defender_of(a) or {}).get('detection ID') in linked_def)
        stats = {'window_minutes': self.window, 'matched': matched, 'fetched': len(docs), 'correlated': len(related_docs), 'shown': len(related),
                 'uncorrelated': max(matched - len(related_docs) - def_linked_n, 0), 'seed_processes': len(seed)}
        if matched > len(docs):
            stats['truncated_fetch'] = matched - len(docs)
        signals = {}
        if os.environ.get('TRIAGE_DISCOVERY_CONTEXT', '1') != '0' and cs.is_discovery(alert):
            signals['discovery'] = cs.discovery_context(alert, cs.fetch_neighbors(self.ix, alert))
        if os.environ.get('TRIAGE_KNOWN_PARENTS', '1') != '0':
            m = cs.parent_signal(alert)
            if m:
                signals['parent'] = m
        return {'alert': anchor, 'details': alert_fields(alert), 'signals': signals, 'defender': verdicts, 'related': related, 'stats': stats}


def render_text(e, budget_tokens=12000):
    """Texte compact de l'enrichissement, borné à `budget_tokens` (estimation prudente, 2,0 caractères par token)."""
    lines, used = [], 0

    def add(line):
        nonlocal used
        n = est_tokens(line + '\n')
        if used + n > budget_tokens:
            return False
        lines.append(line); used += n
        return True
    add(f"ALERT: {render_line(e['alert'])}")
    if e.get('details') and os.environ.get('TRIAGE_ALERT_DETAILS', '1') != '0':               # TRIAGE_ALERT_DETAILS=0 : comparaison avant/après (banc d'essai)
        add('ALERT DETAILS (every field present in the alert log, as field: value; same untrusted data as the ALERT line, complete):')
        for line in details_lines(e['details']):
            add(line)
    for line in (cs.render_discovery(e['signals']['discovery']) if (e.get('signals') or {}).get('discovery') else []):
        add(line)
    for line in (cs.render_parent(e['signals']['parent']) if (e.get('signals') or {}).get('parent') else []):
        add(line)
    if e['defender']:
        add('DEFENDER VERDICTS (link=detection ID (certain) = same detection as the alert; link=path (heuristic) = the detected file name also appears in the alert or its process chain; a hypothesis, never proof):')
        for v in e['defender']:
            ev = ' -> '.join(f"event {x['event']} @{x['time']}" + (f":{x['action']}({x['action_id']})" if x['action'] else '') for x in v['events'])
            add(f"  detection={v['detection_id']} threat=\"{v['threat']}\" severity={v['severity']} process=\"{v['process']}\" path=\"{v['path']}\" "
                f"status={v['status']} final_action={v['final_action']} defender_events=[{ev}] link={v['link']['by']}{'(certain)' if v['link']['certain'] else '(heuristic)'}")
    else:
        add('DEFENDER VERDICTS: none linked to this alert')
    st = e['stats']
    add(f"CORRELATED ALERTS (same process, parent/child process chain, or same file name; same agent, +/-{st['window_minutes']} min): {st['correlated']} found, {st['shown']} shown")
    for s in e['related']:
        if not add(f"  [{s['relation']}] " + render_line(s)):
            add('  (remaining correlated alerts omitted for budget)'); break
    if not e['related']:
        add('  none')
    add(f"NOT CORRELATED: {st['uncorrelated']} other alerts on the same agent within the same interval have no process, file or detection link with this alert. They are not shown and are not evidence.")
    return '\n'.join(lines)
