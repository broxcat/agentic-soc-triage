"""Journal d'audit : une ligne JSON par événement, sur stdout (docker logs) ET dans un fichier (volume) si AUDIT_LOG_FILE est défini.
Règle 5 de la section 5 du CLAUDE.md : entrée, prompt, sortie brute du LLM, verdict, SANS secrets. Les secrets ne passent jamais ici :
la clé TheHive, le mot de passe de l'indexer et le token du service ne sont jamais des arguments de `event`, et `scrub` retire tout ce qui y ressemble."""
import datetime as dt
import json
import os
import re
import sys
import threading

_LOCK = threading.Lock()
_SECRET_ENV = ('THEHIVE_API_KEY_LLM', 'WAZUH_SVC_PASSWORD', 'TRIAGE_AGENT_TOKEN')


def scrub(text):
    """Masque toute valeur de secret présente dans l'environnement, et les en-têtes Bearer."""
    out = str(text)
    for name in _SECRET_ENV:
        v = os.environ.get(name)
        if v and len(v) >= 8:
            out = out.replace(v, f'<{name}:masked>')
    return re.sub(r'(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}', r'\1<masked>', out)


def event(kind, **fields):
    rec = {'ts': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ'), 'event': kind}
    rec.update(fields)
    line = scrub(json.dumps(rec, ensure_ascii=False, default=str))
    with _LOCK:
        print(line, file=sys.stdout, flush=True)
        path = os.environ.get('AUDIT_LOG_FILE')
        if path:
            try:
                with open(path, 'a', encoding='utf-8') as f:
                    f.write(line + '\n')
            except OSError as e:
                print(json.dumps({'event': 'audit_file_error', 'error': type(e).__name__}), flush=True)
    return rec
