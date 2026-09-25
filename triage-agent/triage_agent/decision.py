"""Décision de triage : schéma et validation (section 5, défense 2). Sortie du LLM (étape 4).

Le schéma est envoyé à Ollama (champ `format`) ET revalidé ici : le serveur d'inférence contraint la génération, mais le service ne lui fait pas confiance.
Toute sortie vide, non JSON, tronquée ou hors schéma devient `needs_review` / `low` : jamais un verdict deviné. Aucun verdict n'a de pouvoir de clôture (défense 3).
"""
import re

VERDICTS = ('true_positive', 'false_positive', 'needs_review')
CONFIDENCES = ('high', 'medium', 'low')
OBSERVABLE_TYPES = ('ip', 'hash', 'domain', 'username', 'process', 'filepath', 'command', 'threat_name')
LIST_KEYS = ('benign_explanations', 'suspicious_explanations', 'missing_evidence', 'validation_steps')
KEYS = ('verdict', 'confidence', 'summary', 'benign_explanations', 'suspicious_explanations', 'missing_evidence', 'validation_steps', 'observables', 'reasoning')
MAX_SUMMARY, MAX_REASONING, MAX_OBS, MAX_VALUE = 1200, 2500, 10, 300
MAX_ITEMS, MAX_ITEM = 5, 300
# benign ET suspicious sont OBLIGATOIRES (au moins une explication de chaque côté) : anti-sur-confiance, le modèle doit raisonner des deux côtés.
# missing_evidence peut être vide (rien ne manque) ; validation_steps doit proposer au moins une vérification.
MIN_ITEMS = {'benign_explanations': 1, 'suspicious_explanations': 1, 'missing_evidence': 0, 'validation_steps': 1}

SCHEMA = {
    'type': 'object',
    'properties': {
        'verdict': {'type': 'string', 'enum': list(VERDICTS)},
        'confidence': {'type': 'string', 'enum': list(CONFIDENCES)},
        'summary': {'type': 'string'},
        **{k: {'type': 'array', 'items': {'type': 'string'}} for k in LIST_KEYS},
        'observables': {'type': 'array', 'items': {'type': 'object', 'properties': {
            'type': {'type': 'string', 'enum': list(OBSERVABLE_TYPES)}, 'value': {'type': 'string'}}, 'required': ['type', 'value'], 'additionalProperties': False}},
        'reasoning': {'type': 'string'},
    },
    'required': list(KEYS),
    'additionalProperties': False,
}

_IPV4 = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
_HASH = re.compile(r'^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$')
_DOMAIN = re.compile(r'^(?=.{4,253}$)(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}$')
_FORMAT = {'ip': _IPV4, 'hash': _HASH, 'domain': _DOMAIN}


def fallback(reason):
    return {'verdict': 'needs_review', 'confidence': 'low', 'summary': f'Automatic triage produced no usable result ({reason}). Manual review required.',
            'reasoning': '', 'observables': [], 'valid': False, 'reason': reason, **{k: [] for k in LIST_KEYS}}


def validate(d):
    """Retourne une décision propre (clés connues, types vérifiés, `valid: True`) ou `fallback(...)`."""
    if not isinstance(d, dict):
        return fallback('output is not a JSON object')
    if set(d) != set(KEYS):
        return fallback('keys differ from the schema: ' + ','.join(sorted(map(str, set(d) ^ set(KEYS))))[:80])
    if d['verdict'] not in VERDICTS:
        return fallback('invalid verdict')
    if d['confidence'] not in CONFIDENCES:
        return fallback('invalid confidence')
    s, r = d['summary'], d['reasoning']
    if not isinstance(s, str) or not s.strip() or len(s) > MAX_SUMMARY:
        return fallback('invalid summary')
    if not isinstance(r, str) or not r.strip() or len(r) > MAX_REASONING:
        return fallback('invalid reasoning')
    for k in LIST_KEYS:
        v = d[k]
        if not isinstance(v, list) or not MIN_ITEMS[k] <= len(v) <= MAX_ITEMS or not all(isinstance(x, str) and x.strip() and len(x) <= MAX_ITEM for x in v):
            return fallback(f'invalid {k}')
    obs = d['observables']
    if not isinstance(obs, list) or len(obs) > MAX_OBS or not all(
            isinstance(o, dict) and set(o) == {'type', 'value'} and o['type'] in OBSERVABLE_TYPES and isinstance(o['value'], str) and 0 < len(o['value']) <= MAX_VALUE
            for o in obs):
        return fallback('invalid observables')
    return {'verdict': d['verdict'], 'confidence': d['confidence'], 'summary': s.strip(), 'reasoning': r.strip(), 'observables': obs, 'valid': True, 'reason': '',
            **{k: [x.strip() for x in d[k]] for k in LIST_KEYS}}


def grounded_observables(obs, evidence_text):
    """Ne garde que les observables dont la valeur figure LITTÉRALEMENT dans les données fournies au modèle (pas d'hallucination) et, pour ip/hash/domaine,
    au format attendu. Retourne (gardés, rejetés)."""
    keep, drop = [], []
    for o in obs:
        pat = _FORMAT.get(o['type'])
        if o['value'] in evidence_text and (pat is None or pat.match(o['value'])):
            keep.append(o)
        else:
            drop.append(o)
    return keep, drop


_MD = re.compile(r'!?\[[^\]]*\]\([^)]*\)|`|<[^>]*>|[<>]')


def sanitize_text(text, max_len):
    """Texte produit par le LLM à partir de données d'attaquant, destiné à être AFFICHÉ dans TheHive (rendu markdown) : retire liens/images markdown, HTML,
    backticks et caractères de contrôle (sauf saut de ligne)."""
    t = ''.join(c for c in str(text) if c == '\n' or c >= ' ')
    t = _MD.sub('', t)
    return t.strip()[:max_len]


# Identifiants ATT&CK : un identifiant cité par le modèle mais ABSENT des données est retiré (un ATT&CK faux induit l'analyste en erreur).
_TID = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
_TID_EVIDENCE = re.compile(r'\bT\d{4}(?:[._]\d{3})?')
TID_REMOVED = '[unsupported ATT&CK id removed]'


def strip_unsupported_technique_ids(text, evidence_text):
    """Retire de `text` tout identifiant Txxxx / Txxxx.xxx qui n'apparaît pas dans `evidence_text` (« T1053_005 » vaut « T1053.005 » ; « T1053 » est accepté si une
    sous-technique T1053.xxx figure dans les données). Retourne (texte, identifiants retirés)."""
    present = {m.group(0).replace('_', '.') for m in _TID_EVIDENCE.finditer(evidence_text)}
    bases = {t.split('.')[0] for t in present}
    removed = []

    def repl(m):
        t = m.group(0)
        if t in present or ('.' not in t and t in bases):
            return t
        removed.append(t)
        return TID_REMOVED
    return _TID.sub(repl, text), removed
