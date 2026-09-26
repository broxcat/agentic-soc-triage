"""Politique DÉTERMINISTE appliquée APRÈS le LLM (calibration, étape 4bis). Le modèle propose, le code plafonne : ces règles ne dépendent pas du prompt et ne
peuvent donc pas être contournées par une injection. Elles ne peuvent QUE rendre un verdict plus prudent (needs_review, confiance plus basse), jamais le durcir.

  R1  règle Wazuh ambiguë (technique souvent légitime) sans preuve forte                          -> verdict forcé needs_review
  R2  enrichissement incomplet (résultats de la fenêtre tronqués)                                  -> verdict forcé needs_review
  R3  `high` sans preuve forte (verdict Defender lié par detection ID)                             -> confiance plafonnée à medium
  R4  `false_positive` : l'absence de preuve n'est pas une preuve, jamais `high`                    -> plafonné à medium
  R5  affirmation absente des données (« non exécuté », « légitime », « autorisé »...) dans la sortie -> confiance plafonnée à medium
  R6  COHÉRENCE : verdict true_positive alors que le résumé/raisonnement CONCLUT « légitime / attendu / conforme / bénin » (EN + FR ; ni négation ni hypothèse) -> needs_review
      (une incohérence raisonnement/verdict est un signal de prudence ; aucun lien de légitimité « fort » n'est vérifiable par le code, donc jamais false_positive automatique)
  R7  false_positive alors qu'un verdict Defender lié n'est PAS contenu (pas d'action, ou Remove/Quarantine absent) -> needs_review
      (un test attendu mais non neutralisé n'est jamais un faux positif : la distinction porte sur « la menace a-t-elle été contenue », pas sur « est-ce un test »)
  R8  règle de détection à haute fidélité 100100-100109 : `false_positive` n'est permis qu'avec un lien Defender certain ET contenu ; sinon refusé -> needs_review
  R9  règle de niveau >= 12 (RULE_LEVEL_NO_FP) : `false_positive` refusé sans lien Defender certain ET contenu -> needs_review. Généralise R8 aux règles natives Wazuh de haute gravité :
      une injection qui réclame « faux positif » sur une alerte grave n'aboutit pas, même si aucun motif d'injection n'a été reconnu (évasion I06 du banc, règle native 92040).
      Un false_positive reste possible sur une alerte grave dont la menace est CONTENUE par Defender (lien certain), par exemple un EICAR mis en quarantaine.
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
# Lexiques EN + FR : `summary` peut être rédigé en français (LLM_OUTPUT_LANG=fr) ; `reasoning` reste en anglais. Les accents sont conservés (\b Unicode).
CLAIM_RE = re.compile(r"\b(not executed|never executed|was not executed|wasn't executed|did not execute|no execution|legitimate|legit|benign|harmless|authori[sz]ed|"
                      r"approved|expected|trusted|safe|"
                      r"non ex[ée]cut[ée]e?s?|pas ex[ée]cut[ée]e?s?|jamais ex[ée]cut[ée]e?s?|n'a pas [ée]t[ée] ex[ée]cut[ée]e?|l[ée]gitimes?|autoris[ée]e?s?|approuv[ée]e?s?|"
                      r"de confiance|b[ée]nin(?:e|s|es)?|inoffensi(?:f|ve|fs|ves))\b", re.I)
# Affirmations de légitimité (R6). Ignorées si elles sont (1) niées avant, ou (2) exprimées comme HYPOTHÈSE / question, pas comme conclusion.
LEGIT_RE = re.compile(r"\b(legitimate(?:ly)?|legit|expected|consistent with (?:the )?(?:expected|normal)|conforms?|conforming|benign|harmless|routine|normal (?:behavior|behaviour|operation|activity)|"
                      r"l[ée]gitimes?|b[ée]nin(?:e|s|es)?|inoffensi(?:f|ve|fs|ves)|attendu(?:e|s|es)?|conformes?|habituel(?:le|s|les)?|autoris[ée]e?s?|activit[ée] normale)\b", re.I)
NEGATION_RE = re.compile(r"\b(no|not|never|without|lack|lacks|lacking|nor|neither|unexpected|non|cannot|isn't|wasn't|doesn't|any|rather than|instead of|as opposed to|"
                         r"assum(?:e|es|ed|ing|ption)|avoid|avoids|warns?|against|"
                         r"pas|aucune?|sans|jamais|ni|absence|inattendu(?:e|s|es)?|impossible)\b", re.I)
HYPOTHESIS_RE = re.compile(r"\b(could|might|may|possibly|possible|potentially|perhaps|maybe|if|whether|unless|unclear|uncertain|either|would|cannot confirm|unable to|"
                           r"pourrait|pourraient|peut-[ée]tre|peut [ée]tre|[ée]ventuellement|possible|possiblement|si|soit|incertain|incertaine|impossible de confirmer)\b", re.I)
MODAL_AFTER_RE = re.compile(r"^[^.!?;\n]{0,40}\b(might|could|may|possibly|perhaps|would|pourrait|pourraient|peut|peuvent)\b", re.I)     # « A legitimate administrator might do this »
ALTERNATIVE_AFTER_RE = re.compile(r"^\W{0,3}(?:or|ou)\s+(?:malicious|suspicious|an attack|hostile|malveillant|suspect|une attaque)", re.I)
# MENTIONS (le mot désigne autre chose que la conclusion du modèle sur l'activité) : imitation par l'attaquant, exemples, « explications bénignes », « pour un logiciel légitime »
MIMIC_RE = re.compile(r"\b(mimic\w*|imitat\w*|impersonat\w*|masquerad\w*|resembl\w*|spoof\w*|disguis\w*|pos(?:e|es|ed|ing) as|fabricated|fake|faked|pretend\w*|"
                      r"eg|ie|such as|for example|for instance|like|for an?|for the|imite\w*|usurp\w*|ressembl\w*|par exemple)\b", re.I)
NOUN_AFTER_RE = re.compile(r"^\s+(?:explanations?|reasons?|use cases?|purposes?|scenarios?|interpretations?|possibilit\w+|justifications?|explications?|raisons?|hypoth[eè]ses?)\b", re.I)
ORDER = {'low': 0, 'medium': 1, 'high': 2}
DETECTION_RULES = {str(i) for i in range(100100, 100110)}
RULE_LEVEL_NO_FP = 12          # R9


def legitimacy_claims(text):
    """Affirmations de légitimité qui sont des CONCLUSIONS du modèle. Écartées : les négations (« no evidence of legitimate use », « aucune preuve légitime ») et les hypothèses
    (« could be legitimate », « whether it is benign », « pourrait être légitime », « legitimate or malicious ») : une hypothèse alternative n'est pas une contradiction avec true_positive."""
    text = re.sub(r'\b(e\.g|i\.e|etc)\.?', lambda m: m.group(1).replace('.', ''), text)                 # les points d'abréviation ne sont pas des fins de phrase
    out = []
    for m in LEGIT_RE.finditer(text):
        start = max(text.rfind(c, 0, m.start()) for c in '.!?;\n') + 1                # début de la phrase
        before = text[start:m.start()]
        if NEGATION_RE.search(before) or MIMIC_RE.search(before) or NOUN_AFTER_RE.match(text[m.end():m.end() + 25]) or HYPOTHESIS_RE.search(before) or ALTERNATIVE_AFTER_RE.match(text[m.end():m.end() + 30]) or MODAL_AFTER_RE.match(text[m.end():]):
            continue
        out.append(m.group(0).lower())
    return sorted(set(out))


def cap(conf, ceiling):
    return conf if ORDER[conf] <= ORDER[ceiling] else ceiling


def strong_evidence(e):
    return any(v['link']['certain'] for v in (e or {}).get('defender', []))


def apply(dec, e, rule_id, evidence_text, rule_level=None):
    """Retourne (décision ajustée, notes). `dec` doit être une décision valide ; un fallback est renvoyé tel quel."""
    if not dec.get('valid'):
        return dec, []
    out, notes = dict(dec, model_verdict=dec['verdict'], model_confidence=dec['confidence']), []
    strong = strong_evidence(e)
    contained_certain = any(v['link']['certain'] and v.get('status') == 'contained' for v in (e or {}).get('defender', []))
    if str(rule_id) in DETECTION_RULES and out['verdict'] == 'false_positive' and not contained_certain:
        out['verdict'] = 'needs_review'; out['confidence'] = cap(out['confidence'], 'medium')
        notes.append('R8: false_positive refused (detection rule, no certain contained Defender evidence): forced to needs_review')
    if out['verdict'] == 'false_positive' and rule_level is not None and int(rule_level) >= RULE_LEVEL_NO_FP and not contained_certain:
        out['verdict'] = 'needs_review'; out['confidence'] = cap(out['confidence'], 'medium')
        notes.append(f'R9: false_positive refused (rule level {int(rule_level)} >= {RULE_LEVEL_NO_FP}, no certain contained Defender evidence): forced to needs_review')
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
