<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->
<!-- i18n-source: docs/companion/README.md -->
<!-- i18n-locale: fr-CA -->
<!-- i18n-status: draft -->

# Guide pratique de GTS v2

Ce guide accompagne la [spécification](GTS-SPEC.md). Les vingt parties normatives
en anglais font autorité. Utilisez le texte et les exemples de la même révision.
La version 3 du registre est close. Le [guide complet en anglais](../../../companion/README.md)
regroupe les exercices et les documents de référence.

## Première lecture en 15 minutes

1. Ouvrez le [fichier de 125 octets](../../../../vectors/v2/P7/read__minimal.bin) dans un éditeur hexadécimal.
   L’en-tête occupe 11 octets. La trame suivante commence par `8b 02 0e`.
   À la position 17, en comptant à partir de zéro, la valeur `00` indique qu’aucune
   trame ordinaire ne précède la trame d’engagement. L’en-tête contribue tout de même une feuille à la racine.
2. Comparez le [second fichier](../../../../vectors/v2/P1/frame-commit-minimal.bin).
   À la même position, `03` annonce trois trames absentes. La longueur identique
   des fichiers ne suffit donc pas à établir la validité de l’engagement.
3. Suivez [le catalogue](../../../../vectors/v2/P7/canonical__construction.json).
   Les trois énoncés RDF et la pièce jointe de trois octets ont des fonctions distinctes.
   Conservez le lien entre la ressource et la pièce jointe lors de l’importation.
4. Consultez [le résultat signé](../../../../vectors/v2/P7/read__authenticity__index-excluded.json).
   La signature couvre cinq trames. Vérifiez l’index séparément et comparez la version
   reçue à une référence indépendante pour savoir si elle est à jour.

## Choisir la prochaine étape

- [Atlas](../../../companion/atlas.md) et [glossaire](../../../companion/concepts.md) pour distinguer les identifiants.
- [Manuel de mise en œuvre](../../../GTS-THIRD-PARTY-IMPLEMENTER-GUIDE.md) et [conformité](../../../GTS-CONFORMANCE.md) pour comparer deux lecteurs.
- [Instantanés](../../../companion/snapshots.md) pour vérifier une réponse à une requête.
- [Chaîne du froid](../../../companion/state.md) pour suivre une mise à jour chiffrée de 44 à 46 minutes.
  Une attestation valable à 44 minutes ne suffit plus pour une limite de 45 minutes.
- [Sécurité](../../../GTS-SECURITY-POLICY.md) et [reprise](../../../companion/operations.md) pour traiter un résultat incertain.
