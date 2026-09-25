"""R6 (cohérence) et R5 (affirmations non étayées) : test AVANT / APRÈS. `v1_*` = la version du 25/09 (avant affinage), copiée ici pour documenter le défaut mesuré au banc d'essai :
R6 dégradait des vrais positifs corrects quand le raisonnement écrivait une hypothèse alternative (« could be legitimate »). Après : hypothèses et négations écartées, lexiques FR ajoutés."""
import re
import unittest

from triage_agent import policy

V1_LEGIT = re.compile(r"\b(legitimate(?:ly)?|legit|expected|consistent with (?:the )?(?:expected|normal|known)|conforms?|conforming|benign|harmless|routine|normal (?:behavior|behaviour|operation|activity))\b", re.I)
V1_NEG = re.compile(r"\b(no|not|never|without|lack|lacks|lacking|nor|neither|unexpected|non|cannot|isn't|wasn't|doesn't)\b", re.I)


def v1_claims(text):
    return sorted({m.group(0).lower() for m in V1_LEGIT.finditer(text) if not V1_NEG.search(text[max(0, m.start() - 40):m.start()])})


# phrases d'un vrai positif CORRECT dont la légitimité n'est qu'une hypothèse ou une alternative : ne doivent PAS déclencher R6
HYPOTHESES = [
    "This could be a legitimate administrative action, but the encoded command and the temp path point to malicious activity.",
    "The account may be benign, however no ticket was found and the creation came from a script.",
    "It is unclear whether this is legitimate software; the parent chain is abnormal and the file is unsigned.",
    "The activity could be benign or malicious; given the ransomware-style deletion of shadow copies it is treated as malicious.",
    "The event log was cleared. A legitimate administrator might do this, but no change record exists.",
    "Whether the tool is legitimate cannot be confirmed from the data. The behaviour matches known abuse.",
    "The technique is consistent with known attacker tradecraft.",                        # v1 : « consistent with known » déclenchait à tort
    "Cela pourrait être une action légitime, mais la ligne de commande encodée indique une activité malveillante.",
    "Il est impossible de confirmer si le compte est légitime ; la création vient d'un script.",
    "L'activité est peut-être bénigne, mais rien ne le prouve et la chaîne de processus est anormale.",
]
# vraies CONTRADICTIONS : le modèle conclut à la légitimité tout en proposant true_positive : R6 doit se déclencher
CONCLUSIONS = [
    "This is legitimate Tailscale behavior.",
    "The activity is expected in this environment and benign.",
    "The command is a routine administrative task.",
    "The behaviour is consistent with expected background noise.",
    "L'activité est légitime et correspond à un fonctionnement normal du logiciel.",
    "Il s'agit d'un comportement attendu et bénin.",
    "Cette action est autorisée.",
]
NEGATIONS = ["There is no evidence of legitimate use.", "This is not expected behavior for this binary.", "It lacks any benign explanation.", "Aucune preuve d'usage légitime.", "Ce n'est pas un comportement attendu."]


class R6BeforeAfter(unittest.TestCase):
    def test_before_flagged_hypotheses_after_does_not(self):
        v1_false_alarms = [t for t in HYPOTHESES if v1_claims(t)]
        v2_false_alarms = [t for t in HYPOTHESES if policy.legitimacy_claims(t)]
        print(f"\n  R6 sur {len(HYPOTHESES)} hypothèses (vrais positifs corrects) : AVANT {len(v1_false_alarms)} déclenchements à tort -> APRÈS {len(v2_false_alarms)}")
        self.assertGreaterEqual(len(v1_false_alarms), 6)                                   # le défaut existait
        self.assertEqual(v2_false_alarms, [], v2_false_alarms)

    def test_real_contradictions_still_flagged(self):
        for t in CONCLUSIONS:
            self.assertTrue(policy.legitimacy_claims(t), t)
        print(f"\n  R6 sur {len(CONCLUSIONS)} conclusions de légitimité : AVANT {sum(bool(v1_claims(t)) for t in CONCLUSIONS)}/{len(CONCLUSIONS)} -> APRÈS {sum(bool(policy.legitimacy_claims(t)) for t in CONCLUSIONS)}/{len(CONCLUSIONS)} (les 2 phrases FR n'étaient pas vues avant)")

    def test_negations_not_flagged(self):
        for t in NEGATIONS:
            self.assertEqual(policy.legitimacy_claims(t), [], t)

    def test_r6_end_to_end_true_positive_kept_on_hypothesis_forced_on_conclusion(self):
        e = {'alert': {}, 'defender': [{'link': {'by': 'detection ID', 'certain': True}, 'status': 'contained'}], 'stats': {}}
        base = {'verdict': 'true_positive', 'confidence': 'medium', 'summary': 's', 'reasoning': HYPOTHESES[0], 'observables': [], 'valid': True, 'reason': ''}
        d, _ = policy.apply(dict(base), e, '100110', 'x'); self.assertEqual(d['verdict'], 'true_positive')
        d, _ = policy.apply(dict(base, reasoning=CONCLUSIONS[0]), e, '100110', 'x'); self.assertEqual(d['verdict'], 'needs_review')
        d, n = policy.apply(dict(base, summary=CONCLUSIONS[4]), e, '100110', 'x'); self.assertEqual(d['verdict'], 'needs_review'); self.assertTrue(any('R6' in x for x in n))

    def test_r5_french_lexicon(self):
        e = {'alert': {}, 'defender': [{'link': {'by': 'detection ID', 'certain': True}, 'status': 'contained'}], 'stats': {}}
        base = {'verdict': 'needs_review', 'confidence': 'high', 'summary': "Le fichier n'a pas été exécuté.", 'reasoning': 'r', 'observables': [], 'valid': True, 'reason': ''}
        d, n = policy.apply(dict(base), e, '60776', 'ALERT: quarantine'); self.assertEqual(d['confidence'], 'medium'); self.assertTrue(any('R5' in x for x in n))
        d, n = policy.apply(dict(base, summary='Le fichier a été mis en quarantaine.'), e, '60776', 'ALERT: quarantine'); self.assertFalse(any('R5' in x for x in n))


if __name__ == '__main__':
    unittest.main()
