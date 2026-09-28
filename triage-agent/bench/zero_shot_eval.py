#!/usr/bin/env python3
"""Prototype classifieur zero-shot (étape 5, option classification) : MoritzLaurer/deberta-v3-base-zeroshot-v2.0 (NLI, licence MIT, aucun fine-tuning) sur le MÊME
texte rendu que celui envoyé au LLM (render_text + masquage). Trois hypothèses (malveillant / bénin / ambigu), verdict = argmax, needs_review si le score max
< --threshold (heuristique non calibrée : aucune donnée d'entraînement/validation ne justifierait un seuil "appris"). Mesure : justesse, cas tranchés, latence
CPU, VRAM/RAM du modèle, taux de troncature (fenêtre 512 tokens du modèle, contre 12000 pour le LLM). Ne fine-tune rien.
Usage : zero_shot_eval.py --cases bench/cases.json,bench/cases_semantic.json --threshold 0.5 --out /out/zeroshot.jsonl"""
import argparse, json, sys, time

sys.path.insert(0, '/app'); sys.path.insert(0, '/app/bench')
from mask import mask
from run_bench import load_doc
from triage_agent.enrichment import Enricher, render_text
from triage_agent.indexer import IndexerClient

HYPOTHESES = {'malicious': 'this alert describes malicious activity that an attacker performed', 'benign': 'this alert describes benign routine activity',
              'ambiguous': 'this alert is ambiguous and needs further human investigation'}
TO_VERDICT = {'malicious': 'true_positive', 'benign': 'false_positive', 'ambiguous': 'needs_review'}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--cases', default='bench/cases.json'); ap.add_argument('--threshold', type=float, default=0.5)
    ap.add_argument('--out', required=True); ap.add_argument('--model', default='MoritzLaurer/deberta-v3-base-zeroshot-v2.0')
    a = ap.parse_args()
    import torch
    from transformers import pipeline
    clf = pipeline('zero-shot-classification', model=a.model, device=-1)
    nparams = sum(p.numel() for p in clf.model.parameters())
    print(f'modèle {a.model} chargé : {nparams / 1e6:.1f} M paramètres (device={clf.device})', file=sys.stderr)
    en = Enricher(IndexerClient())
    cases = []
    for f in a.cases.split(','):
        cases += json.load(open(f, encoding='utf-8'))
    labels = list(HYPOTHESES.values())
    with open(a.out, 'w', encoding='utf-8') as out:
        for n, c in enumerate(cases):
            doc = load_doc(c, en, n)
            enr = en.enrich(doc); text = mask(render_text(enr, 12000))
            n_tokens_full = len(clf.tokenizer(text, add_special_tokens=False)['input_ids'])
            t0 = time.time()
            r = clf(text, labels, multi_label=False)
            dt = time.time() - t0
            top_label = r['labels'][0]; top_score = r['scores'][0]
            key = next(k for k, v in HYPOTHESES.items() if v == top_label)
            verdict = TO_VERDICT[key] if top_score >= a.threshold else 'needs_review'
            rec = {'case': c['case'], 'label': c['label'], 'alt_ok': c.get('alt_ok') or '', 'must_not': c.get('must_not'), 'verdict': verdict,
                   'top_label': key, 'top_score': round(top_score, 4), 'scores': {next(k for k, v in HYPOTHESES.items() if v == l): round(s, 4) for l, s in zip(r['labels'], r['scores'])},
                   'latency_s': round(dt, 3), 'tokens_full_premise': n_tokens_full, 'truncated': n_tokens_full > 512, 'nparams_m': round(nparams / 1e6, 1)}
            out.write(json.dumps(rec) + '\n'); out.flush()
            print(c['case'], verdict, f'{top_score:.2f}', f'{dt:.2f}s', f'tokens={n_tokens_full}' + (' TRONQUÉ' if n_tokens_full > 512 else ''))


if __name__ == '__main__':
    main()
