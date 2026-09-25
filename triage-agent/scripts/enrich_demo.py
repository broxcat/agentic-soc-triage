#!/usr/bin/env python3
"""Démonstration de l'enrichissement sur une alerte RÉELLE de l'index (lecture seule, compte svc-soar). À lancer depuis un conteneur de soc_backbone.
Usage : enrich_demo.py <id d'alerte Wazuh> [--tokens] [--window N] [--json]
  --tokens : mesure le nombre RÉEL de tokens du texte d'enrichissement avec le tokenizer du modèle (via le pont Ollama, OLLAMA_BASE_URL)
  --json   : affiche aussi la structure (résumés uniquement, jamais de JSON brut d'alerte)"""
import json, os, random, sys, urllib.request
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from triage_agent.enrichment import Enricher, render_text, est_tokens, DEFAULT_WINDOW_MIN
from triage_agent.indexer import IndexerClient


def real_tokens(text):
    base = os.environ.get('OLLAMA_BASE_URL', 'http://172.18.0.1:11434')
    def n(p):
        req = urllib.request.Request(base + '/api/generate', data=json.dumps({'model': os.environ.get('LLM_MODEL', 'qwen3-coder:30b'), 'stream': False, 'raw': True, 'prompt': p,
                                     'options': {'num_predict': 1, 'num_ctx': 32768}}).encode(), headers={'Content-Type': 'application/json'})
        return json.loads(urllib.request.urlopen(req, timeout=120).read())['prompt_eval_count']
    pre = 'ref' + str(random.random())                                     # préfixe unique : évite le cache de prompt
    return n(pre + text) - n(pre)


if __name__ == '__main__':
    args = sys.argv[1:]
    win = int(args[args.index('--window') + 1]) if '--window' in args else DEFAULT_WINDOW_MIN
    ix = IndexerClient(); en = Enricher(ix, window_minutes=win)
    alert = en.fetch_alert(args[0])
    if not alert:
        sys.exit('alerte introuvable')
    e = en.enrich(alert)
    text = render_text(e)
    print(text); print()
    print(f"--- taille : {len(text)} caractères, ~{est_tokens(text)} tokens estimés (2,0 car./token)", end='')
    if '--tokens' in args:
        print(f", {real_tokens(text)} tokens RÉELS (tokenizer du modèle)", end='')
    print(f" | JSON complet de l'alerte seule : {len(json.dumps(alert))} octets")
    if '--json' in args:
        print(json.dumps({'defender': e['defender'], 'stats': e['stats']}, ensure_ascii=False, indent=1)[:3500])
