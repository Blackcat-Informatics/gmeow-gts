<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->
<!-- i18n-source: docs/GTS-SPEC.md -->
<!-- i18n-locale: fr-CA -->
<!-- i18n-status: draft -->

# La spécification GTS v2

[Guide pratique et première lecture](companion.md)

GTS transporte un jeu de données RDF et ses pièces jointes dans un fichier auquel on peut ajouter de nouvelles données. La version 2.0 fixe les exigences de mise en œuvre du registre 3. Les textes normatifs sont en anglais.

Le [fichier minimal de 125 octets](../../../v2/P7.md#71-a-minimal-valid-file-one-header-and-one-commit)
contient un en-tête de 11 octets et un engagement valide sans signature. Le fichier relève
de la génération 2, mais son segment utilise la version 1 du registre. Seule la version
du document désigne le texte à consulter. Préciser aussi la révision Git.

Les [cas de comparaison](../../../GTS-CONFORMANCE.md#compare-one-change-at-a-time)
distinguent une signature valide de la confiance accordée à la clé. Sans clé de segment,
un instantané scellé reste opaque. Avec la clé, un ancien lecteur du registre 2 arrête le cumul
au premier type interne critique inconnu après vérification de la charge utile.
Un lecteur du registre 3 accepte les trames conformes. La vérification des assertions
de l’instantané relève de P10.

Seule la version 3 du registre est admise pour une mise en œuvre et pour tout nouveau
segment, y compris la conversion, la reprise et la forme canonique. Lire chaque segment
antérieur selon son en-tête, même dans un fichier mixte. Pour les signatures de première
génération, appliquer la grammaire COSE de la section 9.2 de S1.

La version 3 du registre est close selon [P2 §9](../../../v2/P2.md). Toute modification acceptée
met à jour les tables et le journal dans un même changement. Elle prend effet à la publication de la
révision qui la consigne. Indiquer cette révision de la spécification et le corpus correspondant
avec la déclaration de conformité (P7 §5).

Les [exemples](../../../../vectors/v2/examples/INDEX.md) portent sur les sites isolés,
les justificatifs scellés, la perte d’accès aux clés et les preuves de requêtes privées.
La [migration vérifiée](../../../../vectors/v2/P12/working-state-handoff/INDEX.md)
relie deux fichiers de travail P12 sans modifier le format.

La suite X-Wing fixe exactement la révision préstandard
`draft-connolly-cfrg-xwing-kem-11`; ce choix ne signifie pas que le processus de normalisation externe est terminé. P2 définit
la comparaison à effectuer lors de la publication d'une spécification X-Wing finale et préserve le sens exact des fichiers
existants.

Les signatures ordinaires de la version 2 combinent ML-DSA-65 et Ed25519. La partie P11
permet aussi de certifier les octets d’un préfixe du fichier. À chaque renouvellement, le
vérificateur contrôle les nouvelles listes de révocation pour les signataires et l’autorité
d’horodatage du maillon précédent avant d’avancer un point de contrôle conservé séparément.

La capacité de lecture de P7 contient onze champs et distingue le crédit d’étiquetage du crédit
cryptographique. Une opération gratuite peut être exécutée avec un crédit nul. Si le coût dépasse
le crédit disponible, la lecture s’arrête avant l’opération. En lecture séquentielle, une signature en attente est vérifiée
avec l’identifiant enregistré. Si le rétablissement du lien change l’identifiant signé, une seconde vérification consomme
du crédit. Les observations répétées réutilisent le résultat. Lorsqu’un préfixe complet permet de récupérer un segment, le lecteur débite les opérations de résolution de clé et d’ouverture
admissibles avant de vérifier les signatures. Les débits restent acquis si une décision ultérieure écarte le segment. P11 fixe ses propres limites pour la
certification et le renouvellement.

Si la décision de resynchronisation exige de lire, après la fin d’un élément complet, plus d’octets que la longueur
du préfixe conservé, le lecteur séquentiel poursuit la lecture selon le cadrage initial. Le lecteur qui a accès au
fichier entier peut en relire les octets. [P1 §6.7](../../../v2/P1.md) · [P7 §3.8](../../../v2/P7.md)

[Spécification complète](../../../GTS-SPEC.md) · [Corpus de conformité](../../../../vectors/v2/README.md)

La version 3 du registre permet de réutiliser une charge utile antérieure du même segment
sans modifier les identifiants si l’en-tête reste identique (P1 §3.1a). Un résumé de segment
(P5 §4.5) ne permet d’écarter des trames qu’après vérification des données et authentification
de la couverture (P7 §3.9a). La lecture par plages vise un graphe ou une unité. La compression
zstd reste sans dictionnaire.

P12 permet de modifier sur place des pages d’état en clair ou chiffrées. Chaque
emplacement réserve l’espace nécessaire au bourrage et à l’authentification.
La révision 2 écrit uniquement les pages modifiées et publie la sélection
complète après vérification de la persistance. Une reprise ne relance aucun
programme. La lecture d’un descripteur reste passive. La déclaration signée
lie les valeurs et la politique à une finalité et à un destinataire précis.
La [proposition relative aux preuves](../../../proposals/GIP-working-state-evidence.md)
décrit la vérification d’une page, la réutilisation des calculs vérifiés et les reçus
signés qui distinguent des transactions produisant la même image. Elle précise
les règles de reprise, de migration et de conservation sans modifier les emplacements.

Les segments scellés interdisent les deux index de clôture en clair.
En lecture séquentielle, l’index structurel fournit trois assertions non
vérifiées. Les fichiers imbriqués partagent sept budgets cumulés. La lecture
ordinaire vérifie la structure du certificat. Une opération distincte vérifie
les preuves. Si l’annulation d’un échange reste incertaine, l’extraction
conserve les deux arborescences et signale un résultat indéterminé.

L’[exemple multisite](../../../v2/GUIDE-applications.md#511-two-sites-and-two-isolated-browser-applications)
sépare les autorisations de chaque origine. La [procédure de transfert](../../../v2/P12.md#10-checkpoint-and-handoff)
vérifie la continuité entre deux fichiers de travail à partir d’un point de contrôle indépendant.

Tout lecteur de la version 3 du registre doit repérer, vérifier et interroger les index
facultatifs `string_index` (P5 §4.6). Pour écarter une unité en clair sans la relire,
il faut un résultat négatif, une couverture vérifiée et une signature de confiance
sur le préfixe du même objet (P7 §3.9b). Vérifier séparément les correspondances
qui franchissent les limites des unités. P8 interdit de dériver un index de données scellées.

Les lecteurs du registre 3 prennent en charge les six familles de
`source_index` (P5 §4.7), même si leur écriture est facultative.
La sélection conserve les cas non résolus et exige une comparaison et
une signature de confiance pour toute exclusion. Les recherches groupées
préservent chaque décision individuelle (P7 §§3.9c et 3.9d). Les descripteurs
paginés et les tables inverses de nœuds anonymes concernent la projection
de l’instantané (P10 §§8.7 et 9).

## Parties normatives

- [P1 — Modèle et format binaire](../../../v2/P1.md)
- [P2 — Registre](../../../v2/P2.md)
- [P3 — Contenu RDF](../../../v2/P3.md)
- [P4 — Objets binaires](../../../v2/P4.md)
- [P5 — Durabilité](../../../v2/P5.md)
- [P6 — Signatures](../../../v2/P6.md)
- [P7 — Lecture et conformité](../../../v2/P7.md)
- [P8 — Scellement](../../../v2/P8.md)
- [P9 — Conversion](../../../v2/P9.md)
- [P10 — Instantanés interrogeables](../../../v2/P10.md) Les statistiques de planification et les bornes de comptage progressives portent sur les graphes de l’instantané sélectionné.
- [P11 — Certification des octets et renouvellement des preuves](../../../v2/P11.md)
- [P12 — État de travail, descripteurs de programmes et observations figées](../../../v2/P12.md)
- [L1 — Étiquetage canonique des nœuds anonymes](../../../v2/L1.md)

Profils · [dist](../../../v2/PF-dist.md) · [evidence](../../../v2/PF-evidence.md) · [stream](../../../v2/PF-stream.md) · [bundle](../../../v2/PF-bundle.md) · [files](../../../v2/PF-files.md) · [container](../../../v2/PF-container.md) · [rollset](../../../v2/PF-rollset.md)
