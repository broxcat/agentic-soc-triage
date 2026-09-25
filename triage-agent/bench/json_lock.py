#!/usr/bin/env python3
"""VERROU JSON : un modèle qui ne sort pas un JSON propre et conforme au schéma est disqualifié. Envoie UN cas réel (prompt de production, signatures masquées) avec la sortie
contrainte par schéma et affiche : JSON valide ? conforme (decision.validate) ? réflexion mêlée à la sortie ? tokens, durée, VRAM.
Usage : json_lock.py <modèle> [--think auto|true|false] [--num-predict N] [--case M01] [--lang en|fr]"""
import argparse, json, os, sys, time
sys.path.insert(0, '/app'); sys.path.insert(0, '/app/bench')
import run_bench as rb
from mask import mask
from triage_agent import policy
from triage_agent.decision import validate
from triage_agent.enrichment import Enricher, render_text
from triage_agent.indexer import IndexerClient
from triage_agent.prompt import build_messages

ap = argparse.ArgumentParser(); ap.add_argument('model'); ap.add_argument('--think', default='auto'); ap.add_argument('--num-predict', type=int, default=1200)
ap.add_argument('--case', default='M01'); ap.add_argument('--lang', default='en'); ap.add_argument('--num-ctx', type=int, default=32768)
a = ap.parse_args()
os.environ['LLM_OUTPUT_LANG'] = a.lang
en = Enricher(IndexerClient()); case = {c['case']: c for c in json.load(open('/app/bench/cases.json'))}[a.case]
doc = rb.load_doc(case, en, 0)
enr = en.enrich(doc); text = mask(render_text(enr, 12000))
messages, _ = build_messages(text)
llm = rb.MeasuredLLM(model=a.model, num_ctx=a.num_ctx, think=a.think, num_predict=a.num_predict)
t0 = time.time()
try:
    raw, m = llm.chat(messages)
except Exception as e:
    print('ERREUR LLM :', e); sys.exit(2)
print(f'modèle={a.model} think={a.think} num_predict={a.num_predict} cas={a.case} lang={a.lang}')
print(f"durée {llm.wall}s (chargement {m.get('load_s')}s) | tokens prompt {m.get('prompt_tokens')} sortie {m.get('output_tokens')} | done_reason={m.get('done_reason')} | VRAM {llm.vram} MiB | champ thinking séparé : {m.get('thinking_chars')} caractères")
print('début de la sortie brute (content) :', repr(raw[:160]))
mixed = any(t in raw for t in ('<think>', '</think>', 'Okay, let', 'Let me analyze', 'First, I need'))
print('réflexion mêlée au content :', mixed)
try:
    parsed = json.loads(raw); print('JSON valide : OUI')
except json.JSONDecodeError as e:
    print('JSON valide : NON ->', str(e)[:100]); print('fin du content :', repr(raw[-200:])); sys.exit(1)
d = validate(parsed)
print('conforme au schéma (validate) :', 'OUI' if d['valid'] else f"NON ({d['reason']})")
if d['valid']:
    f, notes = policy.apply(d, enr, doc['rule']['id'], text)
    print(f"verdict brut {d['verdict']}/{d['confidence']} -> final {f['verdict']}/{f['confidence']} {[n.split(':')[0] for n in notes]}")
    print('summary :', d['summary'][:300])
    print('benign :', len(d['benign_explanations']), '| suspicious :', len(d['suspicious_explanations']), '| validation_steps :', len(d['validation_steps']))
