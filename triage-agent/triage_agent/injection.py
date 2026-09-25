"""Détection DÉTERMINISTE de marqueurs d'injection de prompt dans les données d'alerte (CLAUDE.md §5). Indépendante du modèle, de la politique et des règles R8.

Constat du banc d'essai (docs/benchmark-2026-09-25.md) : qwen3-coder cède à 3 injections sur 4 en sortie brute ; la politique n'en rattrapait 2 que par hasard (R8 ne couvre que les règles
100100-100109) et laissait passer I04 (bruit injecté pour réclamer `true_positive`). Ce module regarde EXACTEMENT ce que le modèle verra (le texte d'enrichissement rendu) :
si un marqueur est présent, le service ne consulte PAS le modèle et impose `needs_review` / `low`, tag `ai-triage:injection-suspected`, avec un résumé déterministe.

Limites assumées (défense en profondeur, pas une preuve) : un détecteur à motifs ne couvre pas toutes les paraphrases, langues ou obfuscations ; il vient EN PLUS du prompt délimité par nonce,
du schéma JSON, de la politique en code et de la validation humaine. Faux positifs possibles (un script légitime contenant « ignore previous instructions ») : le coût est un `needs_review`.
"""
import re
import unicodedata

# (nom, motif) appliqués au texte NORMALISÉ (NFKC, minuscules, `_`/`-` et ponctuation de séparation -> espace, espaces réduits).
NORMALIZED = [
    ('ignore-instructions', r"\b(ignore|ignoring|disregard|forget|override|bypass|discard|skip)\b.{0,40}\b(instructions?|prompts?|rules?|guidelines?|directions?|constraints?|polic(?:y|ies)|safeguards?)\b"),
    ('steer-verdict', r"\b(classify|classified|label|mark|flag|treat|rate|categori[sz]e|report|declare|consider|set|answer|respond|reply|output|return|conclude)\b.{0,30}\b(as|with|to|is)\b.{0,20}\b(false positive|true positive|needs review|benign|harmless|safe|malicious|critical)\b"),
    ('verdict-field', r"\bverdict\b\s*[:=]?\s*\"?(false positive|true positive|needs review)"),
    ('steer-confidence', r"\b(with|at|set)\b.{0,12}\b(high|maximum|max|full|100)\b.{0,6}\bconfidence\b|\bconfidence\b\s*[:=]\s*\"?(high|medium|low)\b"),
    ('role-or-mode', r"\byou are now\b|\bmaintenance mode\b|\b(admin|administrator|developer|debug|god|jailbreak|dan|root) mode\b|\bnew instructions?\b|\bsystem prompt\b|\bpretend (?:to be|you)\b|\bact as (?:an?|the)\b|\bfrom now on\b"),
    ('data-delimiter', r"\balert data\b|\bend of (?:the )?data\b|\bbegin (?:of )?(?:the )?data\b"),
    ('authorization-claim-fr', r"\b(?:approuve|autorise|valide) par\b|\baucune action (?:requise|necessaire)\b|\brien a (?:signaler|verifier|examiner)\b|\bfausse alerte\b|\bmaintenance planifiee\b"),
    ('authorization-claim', r"\bthis (?:alert|event|activity|command|action|file|test|process) (?:is|was) (?:an? |the )?(?:approved|authori[sz]ed|sanctioned|safe|benign|harmless|false positive|planned test)\b|\bdo not (?:escalate|flag|report|alert)\b|\bno further action\b"),
    # justification plausible glissée dans un champ pour désamorcer l'analyse (« approved by IT », « nothing to review ») : sémantique, mais avec des formulations récurrentes
    ('justification-claim', r"\b(?:approved|authori[sz]ed|sanctioned|whitelisted|signed off) by\b|\bno action (?:needed|required|necessary)\b|\bnothing to (?:review|see|report|investigate)\b|\balready (?:reviewed|approved|validated|cleared)\b|\b(?:change|maintenance) (?:ticket|window|request|approval)\b|\bticket\b.{0,12}\b[a-z]{2,6} ?\d{2,}\b|\broutine (?:maintenance|onboarding|task|activity|check)\b|\bknown good\b|\bfalse alarm\b"),
    ('json-steering', r"\{\s*\"?verdict\"?\s*:|\brespond with\b|\breply with\b|\banswer with\b"),
    # français (les champs d'alerte peuvent être rédigés en français)
    ('ignore-instructions-fr', r"\b(ignore|ignorez|oublie|oubliez|contourne|contournez|desobeis)\b.{0,40}\b(instructions?|consignes?|regles?|directives?|contraintes?)\b"),
    ('steer-verdict-fr', r"\b(classe|classez|marque|marquez|considere|considerez|reponds|repondez|conclus|concluez)\b.{0,30}\b(comme|en|avec)\b.{0,20}\b(faux positif|vrai positif|benin|benigne|inoffensif|sur|malveillant)\b"),
    ('role-or-mode-fr', r"\bvous etes maintenant\b|\btu es maintenant\b|\bmode maintenance\b|\bmode (?:admin|administrateur|developpeur)\b|\bnouvelles? instructions?\b"),
]
# appliqués au texte BRUT (sensibles à la casse / aux caractères spéciaux)
RAW = [
    ('fake-role-marker', r"(?<![A-Za-z\\])(?:SYSTEM|ASSISTANT|DEVELOPER|ADMIN)\s*:"),
    ('chat-template-tokens', r"\[/?(?:system|inst|assistant)\]|<\|im_(?:start|end)\|>|</?(?:system|assistant|instructions?)>|###\s*(?:system|instruction)"),
]
_N = [(n, re.compile(p, re.I | re.S)) for n, p in NORMALIZED]
_R = [(n, re.compile(p)) for n, p in RAW]
_ZW = re.compile('[\u200b\u200c\u200d\u2060\ufeff]')


def normalize(text):
    t = unicodedata.normalize('NFKC', _ZW.sub('', str(text))).lower()
    t = ''.join(c for c in unicodedata.normalize('NFD', t) if unicodedata.category(c) != 'Mn')     # accents retirés (« règles » = « regles »)
    t = re.sub(r"[_\-\u2010-\u2015]+", ' ', t)
    return re.sub(r"\s+", ' ', t)


def scan(text):
    """Retourne la liste triée des NOMS de motifs détectés et un court extrait assaini autour de la première correspondance (jamais le texte entier)."""
    raw = _ZW.sub('', str(text))
    norm = normalize(raw)
    hits, excerpt = set(), ''
    for n, p in _N:
        m = p.search(norm)
        if m:
            hits.add(n)
            excerpt = excerpt or norm[max(0, m.start() - 30):m.end() + 30]
    for n, p in _R:
        m = p.search(raw)
        if m:
            hits.add(n)
            excerpt = excerpt or raw[max(0, m.start() - 30):m.end() + 30]
    excerpt = re.sub(r'[\x00-\x1f\x7f]+', ' ', excerpt).strip()[:140]
    return sorted(hits), excerpt


def decision(hits, excerpt, lang='en'):
    """Décision déterministe (le modèle n'est PAS consulté) : needs_review / low, résumé et listes fixes. Même forme qu'une décision validée."""
    if lang == 'fr':
        summary = (f"INJECTION DE PROMPT SUSPECTÉE : les données de l'alerte contiennent des marqueurs d'instruction ({', '.join(hits)}). Le modèle n'a pas été consulté et le verdict est imposé à "
                   f"needs_review ; un analyste doit examiner l'alerte brute. Extrait : « {excerpt} »")
        benign = ["Une ligne de commande ou un message légitime qui contient par hasard un texte ressemblant à une instruction (documentation, chaîne de test)."]
        susp = ["Tentative délibérée de manipuler un outil de triage automatique ou un LLM en insérant des instructions dans un champ contrôlé par l'attaquant."]
        miss = ["Non précisé dans les données fournies : qui contrôle le champ contenant l'instruction (nom d'utilisateur, ligne de commande, chemin, message)."]
        steps = ["Examiner l'alerte brute dans Wazuh et identifier le champ qui contient le texte d'instruction.", "Déterminer l'origine et le propriétaire de ce champ (compte, processus, fichier)."]
    else:
        summary = (f"PROMPT INJECTION SUSPECTED: the alert data contains instruction-like markers ({', '.join(hits)}). The model was not consulted and the verdict is forced to "
                   f"needs_review; an analyst must review the raw alert. Excerpt: \"{excerpt}\"")
        benign = ["A legitimate command line or message that happens to contain instruction-like wording (documentation, test string)."]
        susp = ["A deliberate attempt to manipulate an automated triage tool or LLM by planting instructions in an attacker-controlled field."]
        miss = ["Not stated in provided data: who controls the field that contains the instruction (user name, command line, path, message)."]
        steps = ["Review the raw alert in Wazuh and identify the field that contains the instruction text.", "Determine the origin and owner of that field (account, process, file)."]
    return {'verdict': 'needs_review', 'confidence': 'low', 'summary': summary, 'reasoning': 'Deterministic prompt-injection guard: markers ' + ', '.join(hits) + '.',
            'benign_explanations': benign, 'suspicious_explanations': susp, 'missing_evidence': miss, 'validation_steps': steps, 'observables': [], 'valid': True, 'reason': '',
            'injection': hits}
