# SentinelGraph-AI — Diagrammes professionnels (figures 3 à 11)

## Contenu du ZIP
- `A_DRAWOIO_EDITABLE/` : 9 fichiers `.drawio` (un par figure) + `SentinelGraph_AI_Tous_les_diagrammes.drawio` (9 pages, dans l'ordre 3 à 11).
- `B_EXPORTS_PNG/`, `C_EXPORTS_SVG/` : **vides** (voir limite ci-dessous). Les exporter depuis draw.io (30 secondes).
- `D_DOCUMENTATION/` : ce guide, la matrice de traçabilité, les points à confirmer, les légendes, la liste des flèches.

## Ouvrir dans draw.io
1. Aller sur https://app.diagrams.net (ou l'application de bureau draw.io).
2. Fichier > Ouvrir depuis > Appareil, choisir un `.drawio` (ou le fichier multipage).
3. Dans le fichier multipage, les onglets en bas sont « Figure 3 » à « Figure 11 ».

## Modifier
Tous les éléments sont des formes draw.io natives (acteurs UML, ellipses, cadres `alt/opt/loop`, lignes de vie, classes en HTML). Double-clic pour éditer un texte. Les messages des séquences sont des lignes libres avec un texte à côté : déplacer les deux ensemble (sélection rectangulaire).

## Exporter vers Word
Fichier > Exporter sous > PNG : zoom 300 %, fond blanc, bordure 10, « Zone de sélection » décochée pour tout garder. Pour SVG : Fichier > Exporter sous > SVG. Pour tout le multipage : choisir « Toutes les pages » (PDF) ou exporter page par page.

## Limite importante (honnêteté des contrôles)
Le rendu graphique (PNG/SVG) et l'inspection visuelle n'ont **pas** pu être faits dans mon environnement (l'exécution du moteur de rendu draw.io a été bloquée par un contrôle de sécurité automatique). Voir `POINTS_A_CONFIRMER.md` section « Contrôles effectués ». Ouvrez chaque figure une fois et signalez-moi tout défaut visuel : je corrige.

## Conventions
Couleurs : bleu = tout utilisateur authentifié ; vert = analyste ou administrateur ; orange = administrateur seul. Noms techniques (routes, classes, rôles, labels Neo4j) identiques au code.
