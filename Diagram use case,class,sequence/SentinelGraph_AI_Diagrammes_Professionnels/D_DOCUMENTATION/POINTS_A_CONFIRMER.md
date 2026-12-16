# Points à confirmer, écarts et limites

## Contrôles effectués / non effectués
- Effectués : lecture du code (backend, frontend, tests, docker-compose, seed) ; fichiers `.drawio` valides en XML (analyseur Python) ; fichier multipage = les 9 pages dans l'ordre ; contrôle géométrique automatique par figure : aucun élément hors page, aucun chevauchement de formes, aucun texte estimé trop large, aucune ligne traversant une forme non reliée ; sens des flèches listé dans `FLECHES_A_VERIFIER.md`.
- **Non effectués** : ouverture réelle dans draw.io, rendu PNG/SVG, inspection visuelle. Les largeurs de texte sont des estimations. Les dossiers B et C sont vides. Les tests du projet n'ont pas été exécutés.

## Écarts rapport ↔ code
1. Numérotation : la « Liste des figures » du rapport (Gantt = figure 3, cas global = 4, etc.) diffère de la numérotation du corps (figures 3 à 11, suivie ici).
2. Ingestion et détection : le rapport (§1.1.2) enchaîne ingestion puis détection ; le code les sépare (POST /logs et POST /alerts/run-detection). Seul /logs/simulate les enchaîne. La figure 8 montre deux flux distincts.
3. Message de connexion échouée : l'API renvoie « Invalid username or password », mais `request()` convertit tout 401 en `Error('Session expired or unauthorized')` : c'est ce texte que Login affiche. Le compte absent et le mot de passe faux donnent la même réponse.
4. Neo4j : le rapport cite `event_type` pour SecurityEvent ; le code écrit la propriété `type`. Le rapport donne à Server « adresse et métadonnées » ; le code écrit server_id, hostname, status. Alert : propriétés id, title, severity, status, rule_id, timestamp, description.
5. Alert.id dans Neo4j = `_id` MongoDB, pas `alert_id`.
6. `sync_alert` : si `source_ip` est vide, la requête Cypher s'arrête (clauses `WITH … WHERE` en chaîne) et INVOLVES_USER / OCCURRED_ON ne sont pas créées.
7. `custom_query` de /ai/analyze est accepté mais n'est utilisé ni dans le prompt ni dans le repli.
8. GET /rules lit d'abord la collection `rules` (jamais créée) puis `detection_rules`. PATCH n'utilise que `detection_rules`.
9. Aucune route de lecture des `audit_logs` : aucun cas « consulter l'audit » n'est représenté, bien que l'audit soit écrit (F12 du rapport).
10. Aucune route de modification/désactivation/suppression d'un compte : seuls consulter et créer existent.
11. Interface : Dashboard (simulation), Navbar (détection) et Alertes (PATCH) ne masquent pas leurs boutons selon le rôle ; le backend refuse (403). Les diagrammes suivent le backend.
12. Le chat IA (/ai/chat) est ouvert à tous les rôles, y compris Viewer ; /ai/history aussi.

## Choix de modélisation à valider
- Figure 3 : généralisation d'acteurs (Administrator ⊇ Security Analyst ⊇ Viewer) pour représenter le cumul des droits RBAC ; ce n'est pas une hiérarchie présente dans le code (rôles indépendants).
- Figure 3 : MongoDB, Neo4j et Ollama sont dessinés comme systèmes externes (demande du rapport). MongoDB n'a aucune association individuelle (sollicité par tous les cas) ; Neo4j n'est relié qu'à l'exploration du graphe (il est aussi alimenté à l'ingestion et à la détection, indiqué dans son cartouche).
- «include» : Simuler une attaque inclut Ingérer et Lancer la détection (appel direct dans simulator.py). «extend» : analyse de repli étend Analyser avec l'IA (condition Ollama indisponible).
- Figure 10 : la classe `SecurityLog` porte le nom du rapport et du frontend (modèle backend `NormalizedLog`). `AuditLog` n'a pas de modèle Pydantic. Multiplicités Alert→DetectionRule = 1 : l'alerte porte toujours un `rule_id`, sans intégrité référentielle en base.
- Cache IA : AIAnalysis 0..1 par alerte résulte de la logique de cache, pas d'un index unique.
- Les secrets (.env) n'ont pas été lus ni reproduits.
