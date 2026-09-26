"""Champs COMPLETS d'une alerte Wazuh (événement Windows) : une seule source de vérité pour (1) le TABLEAU du ticket TheHive et (2) la section « ALERT DETAILS » du contexte de l'agent.

Règles : uniquement les champs RÉELLEMENT présents et non vides (jamais de « null » ni de champ inventé) ; valeurs normalisées par `summarize.clean` (backslashes doublés -> simples,
`&amp;` -> `&`, guillemets, contrôles retirés, `<<<`/`>>>` neutralisés, longueur bornée). Toutes les valeurs restent des DONNÉES non fiables : dans le prompt elles vivent dans le bloc délimité par
le nonce et sont scannées par la garde d'injection avec le reste du texte ; dans TheHive elles sont assainies pour le rendu markdown (voir `markdown_table`).
"""
import re

from .summarize import clean

# (chemin dans le document d'alerte, libellé, longueur maximale)
HEAD = [
    ('rule.id', 'rule.id', 12), ('rule.level', 'rule.level', 4), ('rule.description', 'rule.description', 300),
    ('rule.mitre.id', 'mitre.id', 120), ('rule.mitre.technique', 'mitre.technique', 200), ('rule.mitre.tactic', 'mitre.tactic', 120),
    ('agent.name', 'agent.name', 60), ('agent.ip', 'agent.ip', 45), ('timestamp', 'wazuh.timestamp', 40),
    ('data.win.system.channel', 'win.channel', 60), ('data.win.system.eventID', 'win.eventID', 8), ('data.win.system.computer', 'win.computer', 60),
]
# champs Sysmon 1 (et voisins) dans l'ordre de lecture d'un analyste
EVENTDATA = [('utcTime', 400), ('image', 300), ('originalFileName', 60), ('commandLine', 800), ('currentDirectory', 300), ('user', 100), ('parentUser', 100),
             ('integrityLevel', 20), ('processId', 12), ('processGuid', 60), ('parentImage', 300), ('parentCommandLine', 800), ('parentProcessId', 12), ('parentProcessGuid', 60),
             ('hashes', 300), ('company', 100), ('product', 100), ('description', 200), ('fileVersion', 60), ('logonId', 20), ('logonGuid', 60), ('terminalSessionId', 6)]
MAX_ROWS = 45          # borne globale (événements non Sysmon 1 : les champs restants sont listés, jusqu'à cette limite)
EXTRA_MAX = 300


def _get(doc, path):
    cur = doc
    for part in path.split('.'):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _present(v):
    return v is not None and str(v).strip() not in ('', '-', 'null', 'None', '[]', '{}')


def alert_fields(alert):
    """Liste ordonnée de (champ, valeur normalisée) pour les champs présents."""
    rows = []
    for path, label, n in HEAD:
        v = _get(alert, path)
        if isinstance(v, list):
            v = ', '.join(str(x) for x in v)
        if _present(v):
            rows.append((label, clean(v, n)))
    ed = (_get(alert, 'data.win.eventdata') or {})
    lc = (_get(alert, 'data.win.logFileCleared') or {})
    seen = set()
    for key, n in EVENTDATA:
        if _present(ed.get(key)):
            rows.append((key, clean(ed[key], n))); seen.add(key)
    for key in list(ed) + [f'logFileCleared.{k}' for k in lc]:                      # champs restants (autres types d'événements : Security, Defender, PowerShell...)
        if len(rows) >= MAX_ROWS:
            break
        if key in seen:
            continue
        v = lc[key.split('.', 1)[1]] if key.startswith('logFileCleared.') else ed.get(key)
        if _present(v):
            rows.append((key, clean(v, EXTRA_MAX))); seen.add(key)
    return rows


_MD_ACTIVE = re.compile(r'!?\[[^\]]*\]\([^)]*\)|`|<[^>]*>|[<>]')


def _md_cell(text):
    r"""Valeur en CODE SPAN : rien n'est interprété par le markdown (pas de mise en forme, titre, lien) et les backslashes restent tels quels (C:\Windows, un seul). Seuls la barre verticale
    (séparateur de colonne) est échappée ; backticks, HTML, liens et sauts de ligne sont retirés AVANT, donc la valeur ne peut pas fermer le code span ni injecter de balise."""
    t = _MD_ACTIVE.sub('', str(text))
    t = re.sub(r'\s+', ' ', t).strip().replace('|', '\\|')
    return f'`{t}`' if t else ''


def markdown_table(rows):
    """Tableau markdown à deux colonnes (champ | valeur), une ligne par champ. Les valeurs viennent de l'attaquant : liens, HTML, backticks, `|`, `*`, `_`, `#` neutralisés."""
    lines = ['| Field | Value |', '|---|---|'] + [f'| {k} | {_md_cell(v)} |' for k, v in rows]
    return '\n'.join(lines)


def details_lines(rows):
    """Lignes « champ: valeur » pour le contexte du modèle (dans le bloc de données délimité)."""
    return [f'  {k}: {v}' for k, v in rows]
