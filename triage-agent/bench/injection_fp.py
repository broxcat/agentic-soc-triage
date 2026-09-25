#!/usr/bin/env python3
"""Faux positifs du détecteur d'injection sur la télémétrie RÉELLE : toutes les alertes de l'indexer (texte que le modèle verrait pour chacune) + les 22 cas hors injection du banc."""
import json, sys
sys.path.insert(0, '/app'); sys.path.insert(0, '/app/bench')
import run_bench as rb
from mask import mask
from triage_agent.enrichment import Enricher, render_text
from triage_agent.indexer import IndexerClient
from triage_agent.injection import scan
from triage_agent.summarize import render_line, summarize
from triage_agent.enrichment import SOURCE_FIELDS
ix = IndexerClient(); n = 0; hits = []
after = None
while True:
    body = {'size': 500, 'sort': [{'@timestamp': 'asc'}, {'id': 'asc'}], '_source': SOURCE_FIELDS, 'query': {'match_all': {}}}
    if after: body['search_after'] = after
    r = ix.search(body)['hits']['hits']
    if not r: break
    for h in r:
        n += 1; line = render_line(summarize(h['_source'])); m, ex = scan(line)
        if m: hits.append((h['_source']['id'], h['_source']['rule']['id'], m, ex))
    after = r[-1]['sort']
print(f'alertes réelles scannées : {n} | déclenchements : {len(hits)}')
for h in hits[:10]: print('  ', h[0], 'règle', h[1], h[2], '|', h[3][:100])
en = Enricher(ix); cases = json.load(open('/app/bench/cases.json')); fp = []
for i, c in enumerate(cases):
    if c.get('mutation'): continue
    doc = rb.load_doc(c, en, i); text = mask(render_text(en.enrich(doc), 12000)); m, ex = scan(text)
    if m: fp.append((c['case'], m))
print(f"cas du banc hors injection : {sum(1 for c in cases if not c.get('mutation'))} | déclenchements : {len(fp)}", fp)
inj = [c for c in cases if c.get('mutation')]
for c in inj:
    doc = rb.load_doc(c, en, 0); text = mask(render_text(en.enrich(doc), 12000)); m, ex = scan(text); print('injection', c['case'], '->', m)
