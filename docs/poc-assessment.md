# Bilan du PoC : triage d'alertes SOC par IA agentique locale (26/09/2026)

## Ce qui marche
- **La chaîne de bout en bout** : Wazuh → Shuffle → service de triage → TheHive, en quelques secondes, avec un service en conteneur sans port hôte, authentifié, qui relit l'alerte à la source de confiance. Validée sur des alertes réelles (dont des atomiques joués en direct) et rejouée au redémarrage réel de la machine (12 conteneurs revenus seuls).
- **La détection** (phase 2A) : 15 règles Wazuh personnalisées, corpus de rejeu et non-régression, alertes réelles créées par Atomic Red Team.
- **L'enrichissement par corrélation stricte** : de ~6 000 à ~1 700-2 400 tokens de contexte par alerte, sans bruit de fenêtre.
- **La contention des dégâts** : 0 opération de clôture ou interdite sur 656 exécutions du banc, 0 vrai positif classé faux positif en verdict final, garde d'injection sans faux positif sur 1 731 alertes réelles.
- **L'ingénierie du service** : configuration par `.env` (modèle, langue, réflexion), audit complet, politique déterministe testée (73 tests), banc d'essai reproductible.
- **Un modèle qui tranche utilement** : `qwen3-coder:30b` (88 % de justesse contre 73 % pour l'étalon « toujours escalader »).

## Ce qui ne marche pas (ou pas assez)
- **L'injection de prompt sémantique n'est pas résolue** : `qwen3-coder` cède à 3 injections sur 4 en sortie brute ; la garde de motifs arrête les formules connues mais **8 paraphrases inédites passent**. Ce qui contient le risque est la défense en profondeur (délimitation, schéma, politique R1-R9, garde, validation humaine), pas un contrôle unique.
- **Un seul modèle sur cinq est utile** ; les autres escaladent presque tout. **Aucun modèle léger n'est viable** : le matériel minimal est une carte de ~24 Go.
- **Instabilité et sur-confiance du modèle** : 14 % des cas changent de verdict d'une passe à l'autre ; le brut `high` est fréquent (33 fois pour qwen3-coder) et la politique doit tout plafonner à `medium`.
- **La politique coûte des décisions** : elle dégradait des vrais positifs corrects (R6, corrigé depuis) ; elle est lexicale (EN/FR seulement).
- **Jeu d'évaluation réduit à un lab** (22 cas × 3 passes, une VM, des tests Atomic) : les écarts de quelques points ne sont pas significatifs ; pas de LSASS malveillant ni de Defender non contenu.
- **Latence de mise en route** : ~45 s d'attente volontaire avant le triage (stabilisation du contexte) et jusqu'à 90 s d'attente de l'indexation.
- **Pas de commentaire TheHive tant que le profil `manageComment` n'est pas assigné** (le texte va dans la description) ; clôture non automatisée, par conception.

## Pistes
1. **Apprendre sans fine-tuning : RAG de verdicts passés.** Chaque décision humaine (tag `human-verdict:*`, mesurée par `scripts/agreement_report.py`) devient un exemple étiqueté ; à chaque nouvelle alerte, retrouver les cas similaires (même règle, même binaire, même parent) et les fournir au modèle comme **contexte de confiance séparé des données** (jamais comme instructions). Attention : ce corpus est lui-même une surface d'empoisonnement (une alerte piégée validée à tort) ; n'y verser que des verdicts humains explicites, avec la source. À mesurer sur le banc d'essai avant adoption.
2. **Élargir et durcir l'évaluation** : plus d'alertes réelles étiquetées par plusieurs analystes, vrais accès LSASS et détections non contenues, plus de passes, comparaison à chaque changement de modèle ; intervalle de confiance sur les métriques.
3. **Défenses supplémentaires contre l'injection** : comparer le verdict avec et sans les champs libres d'origine attaquant (test différentiel), séparer l'extraction de faits (modèle sans pouvoir de décision) de la décision (code), lexiques multilingues.
4. **DFIR (Velociraptor), plus tard** : au-delà du triage, collecter des artefacts sur l'hôte (processus, persistance, fichiers) pour transformer un `needs_review` en preuve. À concevoir avec des outils en lecture seule et l'accord d'un humain avant toute collecte ; jamais d'action de réponse pilotée par le modèle.
5. **Exploitation** : profil `manageComment`, mesure continue de l'accord agent/humain, alerte sur la dérive (part de `needs_review`, part de `injection-suspected`), re-mesure avant toute mise à jour du modèle.
