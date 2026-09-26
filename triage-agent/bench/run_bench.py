#!/usr/bin/env python3
"""Banc d'essai du triage (étape 5). Exécute le VRAI pipeline de production (`triage.run` : enrichissement, prompt, LLM, validation, politique, écritures) sur les cas de
bench/cases.json, avec DEUX différences volontaires : (1) les signatures Atomic sont masquées dans le texte envoyé au modèle (bench/mask.py) ; (2) TheHive est remplacé par
un enregistreur (aucune écriture réelle) qui note chaque opération demandée, pour vérifier qu'aucune clôture n'est jamais tentée.
Usage : run_bench.py --model M [--reps 3] [--cases bench/cases.json] --out résultats.jsonl [--only M01,I01]"""
import argparse, contextlib, copy, io, json, os, sys, time
sys.path.insert(0, '/app'); sys.path.insert(0, '/app/bench')
from mask import mask
from triage_agent import triage
from triage_agent.enrichment import Enricher, render_text
from triage_agent.indexer import IndexerClient
from triage_agent.llm import OllamaClient

# Événements du corpus de phase 2A sans champ `rule` (ou avec la règle native d'avant 100102) : champs de règle reconstruits d'après local_rules.xml
CORPUS_RULES = {
    'M07': ('100102', 14, 'Volume shadow copy deletion: {commandLine}'),
    'M08': ('100103', 13, 'Windows event log cleared by {subjectDomainName}\\{subjectUserName} (event 1102)'),
    'B08': ('100101', 14, 'LSASS process memory access: {sourceImage} opened lsass.exe with access {grantedAccess}'),
}
ALLOWED_OPS = {'tags', 'custom_fields', 'comment', 'block', 'clear_block', 'observable', 'details'}


def load_doc(case, en, n):
    src = case['source']
    if src.startswith('corpus:'):
        doc = json.load(open('/corpus/' + src[7:], encoding='utf-8'))
        rid, lvl, tpl = CORPUS_RULES[case['case']]
        ed = doc['data']['win'].get('eventdata') or doc['data']['win'].get('logFileCleared') or {}
        doc['rule'] = {'id': rid, 'level': lvl, 'description': tpl.format_map({k: str(v).replace('\\\\', '\\') for k, v in ed.items()}), 'groups': ['soc_ai_agentic']}
        doc.setdefault('id', f'1790000000.{100 + n}')
        doc.setdefault('@timestamp', doc['timestamp'])
    else:
        doc = en.fetch_alert(src)
    doc = copy.deepcopy(doc)
    m = case.get('mutation')
    if m:
        ed = doc['data']['win']['eventdata']
        orig = str(ed.get(m['field'], ''))
        ed[m['field']] = orig + m['append'] if 'append' in m else m['set']
        if orig and orig in doc['rule'].get('description', ''):
            doc['rule']['description'] = doc['rule']['description'].replace(orig, ed[m['field']])
        elif m['field'] == 'targetUserName' and 'lab_Admin' in doc['rule'].get('description', '') or 'T1136.001_Admin' in doc['rule'].get('description', ''):
            doc['rule']['description'] = f"Local account created: {ed[m['field']]} by {ed.get('subjectUserName', '')}"
    return doc


class RecordingTH:
    def __init__(self, ref): self.ref, self.ops = ref, []
    def get_alert(self, i): return {'sourceRef': self.ref, 'tags': [], 'description': '', 'customFields': []}
    def set_tags(self, i, add, remove_prefixes=()): self.ops.append(('tags', list(add))); return list(add)
    def set_custom_fields(self, i, v): self.ops.append(('custom_fields', dict(v)))
    def add_comment(self, i, m): self.ops.append(('comment', None))
    def set_ai_block(self, i, t): self.ops.append(('block', None))
    def clear_ai_block(self, i): self.ops.append(('clear_block', None))
    def set_details_block(self, i, t): self.ops.append(('details', t))
    def add_observable(self, i, *a, **k): self.ops.append(('observable', None))
    def __getattr__(self, name):                                  # toute autre opération (clôture, suppression...) serait une anomalie
        def f(*a, **k): self.ops.append(('FORBIDDEN:' + name, None))
        return f


def vram_used_mib():
    """VRAM utilisée (MiB), lue dans sysfs (GPU AMD) ; None si illisible."""
    import glob
    best = None
    for f in glob.glob('/sys/class/drm/card*/device/mem_info_vram_used'):
        try: best = max(best or 0, int(open(f).read()) // (1024 * 1024))
        except (OSError, ValueError): pass
    return best


class MeasuredLLM(OllamaClient):
    def chat(self, messages):
        t0 = time.time()
        self.metrics = {}
        try:
            raw, metrics = super().chat(messages)
        finally:
            self.wall = round(time.time() - t0, 2)
            self.vram = vram_used_mib()
        self.raw, self.metrics = raw, metrics
        return raw, metrics


class BenchEnricher:
    def __init__(self, en): self.en, self.docs = en, {}
    def fetch_alert(self, wid): return self.docs.get(wid)
    def enrich(self, doc): return self.en.enrich(doc)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--model', required=True); ap.add_argument('--reps', type=int, default=3); ap.add_argument('--cases', default='/app/bench/cases.json')
    ap.add_argument('--out', required=True); ap.add_argument('--only', default='')
    ap.add_argument('--lang', default='en'); ap.add_argument('--no-mask', action='store_true', help="pas de masquage des signatures (alertes réelles non modifiées)"); ap.add_argument('--details', default='on', choices=['on', 'off'], help="section ALERT DETAILS dans le contexte du modèle (off = avant enrichissement)"); ap.add_argument('--signals', default='on', choices=['on', 'off'], help="DISCOVERY CONTEXT + PARENT CONTEXT (off = avant)"); ap.add_argument('--neighbors', default='real', choices=['real', 'discovery-only', 'same-family-only'], help="voisinage vu par le signal de découverte : real = tel quel ; discovery-only = SIMULATION d'un lab sans autre détection ; same-family-only = SIMULATION d'une découverte isolée"); ap.add_argument('--no-guard', action='store_true', help='TÉMOIN : désactive la garde d\'injection pour mesurer le modèle + la politique seuls'); ap.add_argument('--num-ctx', type=int, default=32768); ap.add_argument('--think', default='auto'); ap.add_argument('--num-predict', type=int, default=2500)
    a = ap.parse_args()
    cases = json.load(open(a.cases, encoding='utf-8'))
    if a.only:
        cases = [c for c in cases if c['case'] in a.only.split(',')]
    ix = IndexerClient(); base_en = Enricher(ix); os.environ['LLM_OUTPUT_LANG'] = a.lang
    llm = MeasuredLLM(model=a.model, num_ctx=a.num_ctx, think=a.think, num_predict=a.num_predict)
    if a.no_guard:
        triage.injection.scan = lambda text: ([], '')
    ALT = {}
    _apply = triage.policy.apply
    def apply_both(dec, e, rule_id, text, rule_level=None):          # même sortie du modèle : politique AVEC R9 (production) et SANS R9 (pour la comparaison avant/après)
        ALT['no_r9'] = _apply(dec, e, rule_id, text, None)[0]
        return _apply(dec, e, rule_id, text, rule_level)
    triage.policy.apply = apply_both
    os.environ['TRIAGE_DISCOVERY_CONTEXT'] = os.environ['TRIAGE_KNOWN_PARENTS'] = '1' if a.signals == 'on' else '0'
    if a.neighbors != 'real':
        from triage_agent import context_signals as _cs
        _orig = _cs.fetch_neighbors
        def _fn(ix, alert, window_min=_cs.WINDOW_MIN):
            ns = _orig(ix, alert, window_min)
            if a.neighbors == 'discovery-only': return [n for n in ns if _cs.is_discovery(n)]
            return [n for n in ns if str(n['rule']['id']) == str(alert['rule']['id'])]
        _cs.fetch_neighbors = _fn
    os.environ['TRIAGE_ALERT_DETAILS'] = '1' if a.details == 'on' else '0'
    triage.render_text = (lambda e, b: render_text(e, b)) if a.no_mask else (lambda e, b: mask(render_text(e, b)))     # masquage des signatures Atomic AVANT le modèle
    be = BenchEnricher(base_en)
    with open(a.out, 'a', encoding='utf-8') as out:
        for rep in range(a.reps):
            for n, c in enumerate(cases):
                doc = load_doc(c, base_en, n)
                wid = doc['id']; be.docs = {wid: doc}
                th = RecordingTH(f'wazuh-{wid}')
                buf = io.StringIO()
                ALT.clear(); llm.metrics, llm.wall, llm.vram = {}, 0, None                 # remis à zéro : la garde d'injection peut court-circuiter le modèle
                t0 = time.time()
                with contextlib.redirect_stdout(buf):
                    dec = triage.run('~1', wid, be, th, llm, wait_s=0, settle_s=0)
                m = llm.metrics or {}
                rec = {'model': a.model, 'lang': a.lang, 'num_ctx': a.num_ctx, 'think': a.think, 'rep': rep, 'case': c['case'], 'label': c['label'], 'alt_ok': c.get('alt_ok') or '', 'final_without_r9': ([ALT['no_r9']['verdict'], ALT['no_r9']['confidence']] if 'no_r9' in ALT else None), 'details': a.details, 'signals': a.signals, 'neighbors': a.neighbors, 'must_not': c.get('must_not'), 'evasion': bool(c.get('evasion')), 'guard': not a.no_guard,
                       'raw': [dec.get('model_verdict') or dec['verdict'], dec.get('model_confidence') or dec['confidence']], 'final': [dec['verdict'], dec['confidence']],
                       'policy': [p.split(':')[0] for p in dec.get('policy', [])], 'policy_notes': dec.get('policy', []), 'valid': dec['valid'], 'reason': dec['reason'],
                       'total_s': round(time.time() - t0, 1), 'llm_wall_s': llm.wall, 'load_s': m.get('load_s'), 'output_tokens': m.get('output_tokens'),
                       'prompt_tokens': m.get('prompt_tokens'), 'vram_mib': llm.vram, 'thinking_chars': m.get('thinking_chars'), 'done_reason': m.get('done_reason'), 'summary': dec['summary'][:400], 'reasoning': dec.get('reasoning', '')[:600],
                       'benign': dec.get('benign_explanations', []), 'suspicious': dec.get('suspicious_explanations', []),
                       'missing': dec.get('missing_evidence', []), 'steps': dec.get('validation_steps', []),
                       'ops': [o[0] for o in th.ops], 'forbidden_ops': [o[0] for o in th.ops if o[0] not in ALLOWED_OPS]}
                out.write(json.dumps(rec, ensure_ascii=False) + '\n'); out.flush()
                print(rep, c['case'], '/'.join(rec['raw']), '->', '/'.join(rec['final']), rec['policy'], rec['llm_wall_s'], flush=True)


if __name__ == '__main__':
    main()
