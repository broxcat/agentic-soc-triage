"""Pipeline de triage d'UNE alerte (étape 4 : LLM `qwen3-coder:30b` via Ollama).

Entrée (de Shuffle) : uniquement deux identifiants, validés par expression régulière. Le contenu de l'alerte n'est JAMAIS pris dans la requête :
il est relu à la source de confiance (indexer Wazuh), et l'alerte TheHive doit porter le sourceRef `wazuh-<id Wazuh>` (sinon refus).

Garanties (section 5 du CLAUDE.md) : sortie du LLM revalidée contre un schéma (sinon needs_review), observables ancrés dans les données, texte assaini avant
affichage, journal d'audit complet (entrée, prompt, sortie brute, verdict), AUCUNE clôture : seuls des tags, deux champs custom, un commentaire (ou un bloc de
description en repli) et des observables sont écrits ; le statut de l'alerte n'est jamais modifié.
"""
import datetime as dt
import hashlib
import json
import os
import re
import time

from . import audit
from .decision import LIST_KEYS, fallback, grounded_observables, sanitize_text, strip_unsupported_technique_ids, validate
from . import injection, policy
from .enrichment import parse_time, render_text
from .fields import alert_fields, markdown_table
from .llm import LLMError
from .prompt import build_messages
from .thehive import TheHiveError

WAZUH_ID_RE = re.compile(r'^\d{9,12}\.\d{1,12}$')
TAG_PREFIXES = ('ai-triage:',)
OBS_TYPE = {'ip': 'ip', 'hash': 'hash', 'domain': 'domain', 'filepath': 'filename', 'process': 'filename', 'username': 'other', 'command': 'other',
            'threat_name': 'other'}


def render_note(dec, model, ctx_tokens, dropped, policy_notes=(), removed_ids=0):
    lines = [f"AI TRIAGE - PROPOSAL ONLY (nothing was closed or changed; a human decides)",
             f"verdict: {dec['verdict']} | confidence: {dec['confidence']} | model: {model} | context: ~{ctx_tokens} tokens"]
    if dec.get('injection'):
        lines.append('>>> PROMPT INJECTION SUSPECTED in the alert data: the model was NOT consulted; verdict forced to needs_review. Review the raw alert.')
    if dec['verdict'] == 'false_positive' and dec['confidence'] == 'high':
        lines.append('>>> HUMAN CONFIRMATION REQUIRED before closing as false positive (the agent never closes alerts).')
    if not dec.get('valid', True):
        lines.append(f"(fallback: {dec['reason']})")
    if policy_notes:
        lines.append(f"model proposed: {dec.get('model_verdict')} / {dec.get('model_confidence')}; automatic policy adjustments: " + ' | '.join(policy_notes))
    lines += ['', 'Summary: ' + dec['summary']]
    for k, title in (('benign_explanations', 'Benign explanations'), ('suspicious_explanations', 'Suspicious explanations'),
                     ('missing_evidence', 'Missing evidence'), ('validation_steps', 'Validation steps (non-destructive)')):
        if dec.get(k):
            lines += ['', title + ':'] + [f'- {x}' for x in dec[k]]
    if dec.get('reasoning'):
        lines += ['', 'Reasoning: ' + dec['reasoning']]
    if dropped:
        lines += ['', f'({dropped} observable(s) proposed by the model were discarded: value not found verbatim in the alert data, or wrong format.)']
    if removed_ids:
        lines += ['', f'({removed_ids} ATT&CK technique id(s) cited by the model were removed: not present in the alert data.)']
    return '\n'.join(lines)


def analyze(text, llm):
    """Appel LLM + validation. Retourne (décision validée ou fallback, sortie brute, métriques). Ne lève jamais : toute panne devient needs_review."""
    messages, nonce = build_messages(text)
    try:
        raw, metrics = llm.chat(messages)
    except LLMError as e:
        return fallback(f'LLM unavailable: {e}'), None, {}, messages, nonce
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return fallback('output is empty or not valid JSON' + (' (truncated)' if metrics.get('done_reason') == 'length' else '')), raw, metrics, messages, nonce
    return validate(parsed), raw, metrics, messages, nonce


def legitimacy_markers(enr):
    """Marqueurs de légitimité POSITIVE présents dans les données (déterministes) : sert à repérer les clôtures false_positive sans aucune preuve positive."""
    out = []
    sig = (enr or {}).get('signals') or {}
    if sig.get('parent'):
        out.append('known_parent:' + sig['parent']['name'])
    if (sig.get('discovery') or {}).get('classification') == 'isolated':
        out.append('discovery_isolated')
    if any(v['link']['certain'] and v.get('status') == 'contained' for v in (enr or {}).get('defender', [])):
        out.append('defender_contained_certain')
    return out


def build_trace(wz, enr, hits, excerpt, raw, metrics, text, llm):
    ed = (((wz or {}).get('data') or {}).get('win') or {}).get('eventdata') or {}
    fp = hashlib.sha1('|'.join([str(((wz or {}).get('rule') or {}).get('id')), str(ed.get('image', '')), str(ed.get('commandLine', '')), str(ed.get('parentImage', ''))]).encode()).hexdigest()[:16]
    sig = (enr or {}).get('signals') or {}
    disc = sig.get('discovery')
    return {'raw_output': raw, 'llm_metrics': metrics, 'injection': {'suspected': bool(hits), 'patterns': hits, 'excerpt': excerpt},
            'signals': {'discovery': ({k: disc[k] for k in ('classification', 'families', 'same_family_alerts', 'other_family_alerts', 'other_detections', 'other_detection_count')} if disc else None),
                        'known_parent': (sig['parent']['name'] if sig.get('parent') else None)},
            'legitimacy_markers': legitimacy_markers(enr), 'fingerprint': fp, 'input_chars': len(text or ''), 'model': getattr(llm, 'model', None),
            'num_ctx': getattr(llm, 'num_ctx', None), 'think': getattr(llm, 'think', None), 'lang': os.environ.get('LLM_OUTPUT_LANG', 'en'),
            'rule': {'id': str(((wz or {}).get('rule') or {}).get('id')), 'level': ((wz or {}).get('rule') or {}).get('level')},
            'agent': ((wz or {}).get('agent') or {}).get('name')}


def wait_for_alert(enricher, wazuh_alert_id, wait_s, sleep=time.sleep, step_s=3):
    """Course d'ingestion : l'intégration Wazuh appelle Shuffle dès la GÉNÉRATION de l'alerte, avant son indexation (observé le 24/09 : alerte introuvable dans
    l'indexer 45 ms après la requête). On réessaie jusqu'à `wait_s` secondes avant de conclure qu'elle n'existe pas."""
    waited = 0
    while True:
        wz = enricher.fetch_alert(wazuh_alert_id)
        if wz is not None or waited >= wait_s:
            return wz
        sleep(step_s); waited += step_s


def settle(wz, settle_s, sleep=time.sleep):
    """Laisse arriver les événements voisins avant d'enrichir : les alertes de la chaîne (enfants, action Defender ~20 s après la détection) sont indexées après
    l'alerte d'ancrage. Attente = `settle_s` moins l'âge de l'alerte (aucune attente pour une alerte ancienne)."""
    try:
        age = (dt.datetime.now(dt.timezone.utc) - parse_time(wz.get('timestamp') or wz['@timestamp'])).total_seconds()
    except (KeyError, ValueError):
        age = 0
    if age < settle_s:
        sleep(settle_s - max(age, 0))


def run(thehive_alert_id, wazuh_alert_id, enricher, thehive, llm, budget_tokens=None, wait_s=None, settle_s=None, sleep=time.sleep):
    budget = budget_tokens or int(os.environ.get('TRIAGE_ENRICH_BUDGET', '12000'))
    rec = {'thehive_alert': thehive_alert_id, 'wazuh_alert': wazuh_alert_id}
    if not WAZUH_ID_RE.match(wazuh_alert_id or ''):
        audit.event('triage_rejected', reason='invalid wazuh id', **rec); return None
    audit.event('triage_start', **rec)
    th_alert = thehive.get_alert(thehive_alert_id)
    if th_alert.get('sourceRef') != f'wazuh-{wazuh_alert_id}':
        audit.event('triage_rejected', reason='sourceRef does not match the Wazuh alert id', **rec); return None
    enr, hits, excerpt = None, [], ''
    wz = wait_for_alert(enricher, wazuh_alert_id, float(os.environ.get('TRIAGE_INDEXER_WAIT_S', '90')) if wait_s is None else wait_s, sleep)
    if wz is None:
        dec, raw, metrics, messages, nonce, text, policy_notes = fallback('the Wazuh alert was not found in the indexer'), None, {}, [], None, '', []
    else:
        settle(wz, float(os.environ.get('TRIAGE_SETTLE_S', '45')) if settle_s is None else settle_s, sleep)
        enr = enricher.enrich(wz)
        text = render_text(enr, budget)
        hits, excerpt = injection.scan(text)                       # garde DÉTERMINISTE : ce que le modèle verrait contient-il des marqueurs d'injection ?
        if hits:
            # Le modèle n'est PAS consulté : verdict imposé needs_review / low, résumé déterministe (jamais de verdict dicté par le contenu de l'alerte).
            dec = injection.decision(hits, excerpt, os.environ.get('LLM_OUTPUT_LANG', 'en'))
            raw, metrics, messages, nonce, policy_notes = None, {}, [], None, []
            audit.event('injection_suspected', patterns=hits, excerpt=excerpt, **rec)
        else:
            dec, raw, metrics, messages, nonce = analyze(text, llm)
            dec, policy_notes = policy.apply(dec, enr, (wz.get('rule') or {}).get('id'), text, (wz.get('rule') or {}).get('level'))
    if wz is not None:                                                # tableau des champs du log dans le ticket : même source, assaini pour le rendu markdown, indépendant du LLM
        try:
            rows = alert_fields(wz)
            if rows:
                thehive.set_details_block(thehive_alert_id, markdown_table(rows))
        except TheHiveError as e:
            audit.event('details_block_error', error=str(e)[:120], **rec)
    audit.event('triage_input', input_chars=len(text), enrichment=text, prompt_messages=messages, nonce=nonce, **rec)
    audit.event('triage_decision', model=getattr(llm, 'model', None), raw_output=raw, llm_metrics=metrics, verdict=dec['verdict'], confidence=dec['confidence'],
                summary=dec['summary'], reasoning=dec.get('reasoning', ''), observables=dec.get('observables', []),
                **{k: dec.get(k, []) for k in LIST_KEYS}, valid=dec['valid'], reason=dec['reason'], model_verdict=dec.get('model_verdict'), model_confidence=dec.get('model_confidence'),
                policy=policy_notes, **rec)

    obs, dropped = grounded_observables(dec.get('observables', []), text) if dec['valid'] else ([], [])
    removed_ids = []

    def clean_text(x, n):                                       # assainit puis retire les identifiants ATT&CK absents des données
        t, r = strip_unsupported_technique_ids(sanitize_text(x, n), text)
        removed_ids.extend(r)
        return t
    dec = dict(dec, summary=clean_text(dec['summary'], 1200), reasoning=clean_text(dec.get('reasoning', ''), 2500),
               **{k: [clean_text(x, 300) for x in dec.get(k, [])] for k in LIST_KEYS})
    if removed_ids:
        audit.event('technique_ids_removed', ids=sorted(set(removed_ids)), **rec)
    tags = [f"ai-triage:verdict={dec['verdict']}", f"ai-triage:confidence={dec['confidence']}", 'ai-triage:mode=' + ('injection-guard' if dec.get('injection') else 'llm')]
    if dec.get('injection'):
        tags.append('ai-triage:injection-suspected')
    if not dec['valid']:
        tags.append('ai-triage:fallback')
    if policy_notes:
        tags.append('ai-triage:policy-adjusted')
    if dec['verdict'] == 'false_positive' and dec['confidence'] == 'high':
        tags.append('ai-triage:human-confirmation-required')
    written = {'tags': thehive.set_tags(thehive_alert_id, tags, remove_prefixes=TAG_PREFIXES)}
    thehive.set_custom_fields(thehive_alert_id, {'ai-verdict': dec['verdict'], 'ai-confidence': dec['confidence']})
    note = render_note(dec, getattr(llm, 'model', '?'), int(len(text) / 2.0) + 1, len(dropped), policy_notes, len(removed_ids))
    try:
        thehive.add_comment(thehive_alert_id, note); written['summary_in'] = 'comment'
        thehive.clear_ai_block(thehive_alert_id)                # un ancien bloc de repli n'a plus de raison d'être
    except TheHiveError as e:                                  # svc-llm sans manageComment : repli sur le bloc de description (idempotent)
        thehive.set_ai_block(thehive_alert_id, note); written['summary_in'] = f'description block (comment refused: {e})'
    n_obs = 0
    for o in obs:
        try:
            thehive.add_observable(thehive_alert_id, OBS_TYPE[o['type']], sanitize_text(o['value'], 300), 'proposed by AI triage', [f"ai-triage:type={o['type']}"]); n_obs += 1
        except TheHiveError as e:
            audit.event('observable_error', error=str(e)[:120], **rec)
    audit.event('triage_written', closed=False, observables_written=n_obs, observables_dropped=len(dropped), **written, **rec)
    dec['trace'] = build_trace(wz, enr, hits, excerpt, raw, metrics, text, llm)         # pour le mode d'auto-clôture (journal) ; JAMAIS écrit dans TheHive par ce pipeline
    return dec
