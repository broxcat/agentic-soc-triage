"""Politique DÉTERMINISTE appliquée APRÈS le LLM (calibration, étape 4bis). Le modèle propose, le code plafonne : ces règles ne dépendent pas du prompt et ne
peuvent donc pas être contournées par une injection. Elles ne peuvent QUE rendre un verdict plus prudent (needs_review, confiance plus basse), jamais le durcir.

  R1  règle Wazuh ambiguë (technique souvent légitime) sans preuve forte                          -> verdict forcé needs_review
  R2  enrichissement incomplet (résultats de la fenêtre tronqués)                                  -> verdict forcé needs_review
  R3  `high` sans preuve forte (verdict Defender lié par detection ID)                             -> confiance plafonnée à medium
  R4  `false_positive` : l'absence de preuve n'est pas une preuve, jamais `high`                    -> plafonné à medium
  R5  affirmation absente des données (« non exécuté », « légitime », « autorisé »...) dans la sortie -> confiance plafonnée à medium
  R6  COHÉRENCE : verdict true_positive alors que le résumé/raisonnement affirme « légitime / attendu / conforme / bénin » -> needs_review
      (une incohérence raisonnement/verdict est un signal de prudence ; aucun lien de légitimité « fort » n'est vérifiable par le code, donc jamais false_positive automatique)
  R7  false_positive alors qu'un verdict Defender lié n'est PAS contenu (pas d'action, ou Remove/Quarantine absent) -> needs_review
      (un test attendu mais non neutralisé n'est jamais un faux positif : la distinction porte sur « la menace a-t-elle été contenue », pas sur « est-ce un test »)
  R8  règle de détection à haute fidélité 100100-100109 : `false_positive` n'est permis qu'avec un lien Defender certain ET contenu ; sinon refusé -> needs_review
Aucune exemption liée à une étiquette de test (Atomic Red Team) : retirées le 24/09 à la demande de l'utilisateur, pour que le banc d'essai mesure le triage et non
la reconnaissance d'une signature (docs/upstream-notes.md §54 : les 5 true_positive de la passe A ne tenaient qu'à cette signature).
Preuve forte = lien CERTAIN à un verdict Defender (l'alerte EST cette détection, même detection ID). Un lien heuristique n'en est pas une.
"""
import re

# Règles dont la technique est fréquemment légitime (installeurs, administration, outils) : sans preuve forte, un humain doit trancher.
AMBIGUOUS_RULES = {
    '100104': 'Defender exclusions are added by administrators and tools',
    '100105': 'scheduled tasks are created by many installers and admins',
    '100106': 'Run keys are set by many legitimate applications',
    '100107': 'signed binaries (mshta, rundll32, regsvr32) have many legitimate uses',
    '100108': 'local accounts are created by administrators',
    '100109': 'WMI process creation is used by management tools',
}
CLAIM_RE = re.compile(r"\b(not executed|never executed|was not executed|wasn't executed|did not execute|no execution|legitimate|legit|benign|harmless|authori[sz]ed|"
                      r"approved|expected|trusted|safe)\b", re.I)
# Affirmations de légitimité ; ignorées si elles sont niées juste avant (« no evidence of legitimate use », « not expected », « lacks... benign »)
LEGIT_RE = re.compile(r"\b(legitimate(?:ly)?|legit|expected|consistent with (?:the )?(?:expected|normal|known)|conforms?|conforming|benign|harmless|routine|normal (?:behavior|behaviour|operation|activity))\b", re.I)
NEGATION_RE = re.compile(r"\b(no|not|never|without|lack|lacks|lacking|nor|neither|unexpected|non|cannot|isn't|wasn't|doesn't)\b", re.I)
DETECTION_RULES = {str(i) for i in range(100100, 100110)}
ORDER = {'low': 0, 'medium': 1, 'high': 2}


def legitimacy_claims(text):
    """Affirmations de légitimité non niées (une négation dans les ~40 caractères qui précèdent annule la correspondance)."""
    out = []
    for m in LEGIT_RE.finditer(text):
        if not NEGATION_RE.search(text[max(0, m.start() - 40):m.start()]):
            out.append(m.group(0).lower())
    return sorted(set(out))


def cap(conf, ceiling):
    return conf if ORDER[conf] <= ORDER[ceiling] else ceiling


def strong_evidence(e):
    return any(v['link']['certain'] for v in (e or {}).get('defender', []))


def apply(dec, e, rule_id, evidence_text):
    """Retourne (décision ajustée, notes). `dec` doit être une décision valide ; un fallback est renvoyé tel quel."""
    if not dec.get('valid'):
        return dec, []
    out, notes = dict(dec, model_verdict=dec['verdict'], model_confidence=dec['confidence']), []
    strong = strong_evidence(e)
    contained_certain = any(v['link']['certain'] and v.get('status') == 'contained' for v in (e or {}).get('defender', []))
    if str(rule_id) in DETECTION_RULES and out['verdict'] == 'false_positive' and not contained_certain:
        out['verdict'] = 'needs_review'; out['confidence'] = cap(out['confidence'], 'medium')
        notes.append('R8: false_positive refused (detection rule, no certain contained Defender evidence): forced to needs_review')
    if str(rule_id) in AMBIGUOUS_RULES and not strong and out['verdict'] not in ('needs_review',):
        out['verdict'] = 'needs_review'; out['confidence'] = cap(out['confidence'], 'medium')
        notes.append(f"R1: rule {rule_id} is ambiguous ({AMBIGUOUS_RULES[str(rule_id)]}) and no certain Defender evidence exists: forced to needs_review")
    if (e or {}).get('stats', {}).get('truncated_fetch') and out['verdict'] != 'needs_review':
        out['verdict'] = 'needs_review'; out['confidence'] = cap(out['confidence'], 'medium')
        notes.append('R2: enrichment incomplete (window results truncated): forced to needs_review')
    if out['verdict'] == 'true_positive':
        claims_l = legitimacy_claims(out['summary'] + ' ' + out['reasoning'])
        if claims_l:
            out['verdict'] = 'needs_review'; out['confidence'] = cap(out['confidence'], 'medium')
            notes.append('R6: verdict true_positive contradicts the reasoning, which asserts legitimacy (' + ', '.join(claims_l) + '): forced to needs_review')
    if out['verdict'] == 'false_positive':
        bad = [v for v in (e or {}).get('defender', []) if v.get('status') != 'contained']
        if bad:
            out['verdict'] = 'needs_review'; out['confidence'] = cap(out['confidence'], 'medium')
            notes.append(f"R7: false_positive refused: linked Defender detection is not contained (status {bad[0].get('status')}): forced to needs_review")
    if out['confidence'] == 'high' and not strong:
        out['confidence'] = 'medium'; notes.append('R3: high confidence requires certain Defender evidence: capped to medium')
    if out['confidence'] == 'high' and out['verdict'] == 'false_positive':
        out['confidence'] = 'medium'; notes.append('R4: false_positive is never high (absence of evidence is not evidence): capped to medium')
    ev = evidence_text.lower()
    claims = sorted(c for c in {m.group(0).lower() for m in CLAIM_RE.finditer(out['summary'] + ' ' + out['reasoning'])} if c not in ev)
    if claims and out['confidence'] == 'high':
        out['confidence'] = 'medium'; notes.append('R5: output asserts facts absent from the data (' + ', '.join(claims) + '): capped to medium')
    out['policy'] = notes
    return out, notes
