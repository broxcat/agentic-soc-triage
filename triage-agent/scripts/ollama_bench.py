#!/usr/bin/env python3
"""Mesures Ollama (étape 1) : latence, tokens/s, VRAM (sysfs de la carte AMD), contexte. Stdlib uniquement, sans secret.
Champs de réponse lus tels que renvoyés par /api/chat : total_duration, load_duration, prompt_eval_count/duration, eval_count/duration (durées en ns)."""
import glob, json, sys, time, urllib.request

BASE = 'http://127.0.0.1:11434'
MODEL = 'qwen3-coder:30b'


def vram_used_mib():
    for f in glob.glob('/sys/class/drm/card*/device/mem_info_vram_used'):
        return round(int(open(f).read()) / 1048576)


def call(path, body, timeout=600):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read().decode())
    d['_wall_s'] = round(time.time() - t0, 2)
    return d


def stats(d):
    s = lambda k: d.get(k, 0) / 1e9
    pe, e = d.get('prompt_eval_count', 0), d.get('eval_count', 0)
    return {'wall_s': d['_wall_s'], 'load_s': round(s('load_duration'), 2), 'prompt_tokens': pe,
            'prefill_tok_s': round(pe / s('prompt_eval_duration'), 1) if s('prompt_eval_duration') else None,
            'gen_tokens': e, 'gen_tok_s': round(e / s('eval_duration'), 1) if s('eval_duration') else None}


def ps():
    with urllib.request.urlopen(BASE + '/api/ps', timeout=10) as r:
        return json.loads(r.read().decode()).get('models', [])
