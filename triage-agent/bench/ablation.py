#!/usr/bin/env python3
"""Ablation « signature Atomic » : mêmes alertes, trois conditions, AUCUNE écriture dans TheHive (lecture indexer + appel Ollama seulement).
  A  état actuel      : signature visible, exemptions de politique actives
  B  sans exemption   : signature visible, exemptions de politique désactivées (le modèle peut encore la lire)
  C  sans signature   : signature masquée dans les données ET exemptions désactivées  <- la version qui compte pour l'évaluation
Usage : ablation.py <fichier d'ids Wazuh, un par ligne> <sortie.json>"""
import json, sys, time
sys.path.insert(0, '/app'); sys.path.insert(0, '/app/bench')
from mask import mask
from triage_agent import policy
from triage_agent.enrichment import Enricher, render_text
from triage_agent.indexer import IndexerClient
from triage_agent.llm import OllamaClient
from triage_agent.triage import analyze

ids = [l.strip() for l in open(sys.argv[1]) if l.strip()]
ix, llm = IndexerClient(), OllamaClient()
en = Enricher(ix)
out = []
for wid in ids:
    doc = en.fetch_alert(wid)
    enr = en.enrich(doc)
    base = render_text(enr, 12000)
    row = {'id': wid, 'rule': doc['rule']['id'], 'title': doc['rule']['description'][:70], 'conds': {}}
    for cond in ('A', 'B', 'C'):
        text = mask(base) if cond == 'C' else base
        t0 = time.time()
        dec, raw, metrics, _, _ = analyze(text, llm)
        final, notes = policy.apply(dec, enr, doc['rule']['id'], text)
        row['conds'][cond] = {'raw': [dec['verdict'], dec['confidence']], 'final': [final['verdict'], final['confidence']], 'policy': [n.split(':')[0] for n in notes],
                              'valid': dec['valid'], 's': round(time.time() - t0, 1), 'summary': final['summary'][:300]}
    out.append(row)
    print(wid, row['rule'], {c: '/'.join(v['final']) for c, v in row['conds'].items()}, flush=True)
json.dump(out, open(sys.argv[2], 'w'), indent=1)
