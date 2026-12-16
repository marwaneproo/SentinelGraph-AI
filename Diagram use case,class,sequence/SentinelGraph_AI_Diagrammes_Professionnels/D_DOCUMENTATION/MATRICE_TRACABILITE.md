# Matrice de traçabilité (élément → source → vérification)

Chemins relatifs à `SentinelGraph-AI/backend/app/` sauf mention. Toutes les routes sont préfixées `/api/v1` (`config.py: API_V1_PREFIX`, `main.py`).

## Rôles et RBAC (figures 3 à 6)
| Élément | Source | Vérification |
|---|---|---|
| Rôles Administrator, Security Analyst, Viewer | core/rbac.py `UserRole` | valeurs exactes de l'énumération |
| Tout authentifié | core/rbac.py `require_any_authenticated` | liste des 3 rôles |
| Analyste ou admin | `require_analyst_or_admin` | Administrator + Security Analyst |
| Admin seul | `require_admin` | Administrator |
| S'authentifier POST /auth/login, GET /auth/me | api/auth.py | login non protégé ; /me = any_authenticated |
| Comptes GET/POST /auth/users | api/auth.py | require_admin |
| Tableau de bord GET /analytics/dashboard | api/analytics.py | any_authenticated |
| Journaux GET /logs, GET /logs/{log_id}/verify | api/logs.py | any_authenticated |
| Ingérer POST /logs ; Simuler POST /logs/simulate | api/logs.py | analyst_or_admin ; simulate_attack appelle `log_service.ingest_log` puis `threat_detector.run_detection_pipeline` (engine/simulator.py) → «include» |
| Alertes GET /alerts, /alerts/{id}, /alerts/{id}/evidence | api/alerts.py | any_authenticated |
| Traiter alerte PATCH /alerts/{id} ; détection POST /alerts/run-detection | api/alerts.py | analyst_or_admin |
| Graphe GET /graph/topology, /attackers, /blast-radius/{id}, /attack-paths | api/graph.py | any_authenticated |
| Règles GET /rules (tous) ; PATCH /rules/{rule_id} (analyste/admin) | api/rules.py | aucune route de création/suppression de règle |
| Serveurs GET /servers (tous) ; POST, DELETE (admin) | api/servers.py | require_admin |
| IA : POST /ai/chat, GET /ai/history (tous) ; POST /ai/analyze (analyste/admin) | api/ai.py | |
| Analyse de repli «extend» de l'analyse IA | services/ai_service.py `analyze_threat` : repli si `_call_ollama_investigation` renvoie None | condition d'extension = Ollama indisponible/erreur |
| Frontend : pages Dashboard, Logs, Alerts, Graph, AI, Servers, Rules ; pas de page de gestion des comptes ni d'ingestion | frontend/src/App.tsx, Sidebar.tsx | comptes et ingestion accessibles par l'API seulement |

## Figure 7 — Authentification
| Élément | Source |
|---|---|
| Login → AuthContext.login → request() | frontend/src/pages/Login.tsx `handleSubmit` ; context/AuthContext.tsx `login` ; services/api.ts `request` |
| POST /auth/login, find_one users, verify_password (seulement si compte trouvé), 401 / 403 is_active, update last_login, create_access_token, audit LOGIN_SUCCESS | api/auth.py `login` ; core/security.py |
| Stockage du jeton : `localStorage` clés `sentinel_token`, `sentinel_user` | AuthContext.tsx (preuve explicite) |
| 401 côté client : suppression localStorage + événement `auth:unauthorized` + `Error('Session expired or unauthorized')` | services/api.ts |
| GET /auth/me : `require_any_authenticated` → `decode_access_token` (signature, exp, iss) ; 401 ; 403 | core/rbac.py, core/security.py |

## Figure 8 — Ingestion / détection
| Élément | Source |
|---|---|
| POST /logs → `log_service.ingest_log` : normalisation, `compute_log_hash` chaîné (`_last_hash`), `logs.insert_one`, `neo4j_manager.sync_log_event` dans try/except | api/logs.py ; services/log_service.py |
| Aucune détection déclenchée par `ingest_log` | log_service.py n'importe pas detector ; seul engine/simulator.py appelle les deux |
| POST /alerts/run-detection → `run_detection_pipeline` : 500 derniers logs, detection_rules, 6 règles si activées, dédoublonnage 15 min, `alerts.insert_one`, `sync_alert`, `update_one` last_triggered/trigger_count | api/alerts.py ; engine/detector.py ; engine/rules/*.py |
| 422 / 401 / 403 | Pydantic `RawLogInput` (models/log.py) ; rbac.py |

## Figure 9 — Analyse IA
| Élément | Source |
|---|---|
| POST /ai/analyze, audit AI_INVESTIGATION_RUN | api/ai.py |
| Alerte introuvable → réponse non enregistrée ; preuves ; cache `ai_analyses.find_one` ; Ollama `POST {OLLAMA_HOST}/api/generate` (model, format json, timeout 4 s) ; repli `_generate_expert_fallback_analysis` ; insertion `ai_analyses` ; `update_alert` notes | services/ai_service.py |
| Ollama / modèle : `OLLAMA_HOST`, `OLLAMA_MODEL` | config.py (noms de variables seulement) |

## Figure 10 — Classes
| Classe | Source |
|---|---|
| User | models/user.py ; db/seed_data.py (champs password_hash, created_at) ; api/auth.py (last_login) |
| Server | models/server.py ; api/servers.py (`log_count` calculé) |
| SecurityLog | models/log.py `NormalizedLog` ; services/log_service.py (integrity_version, prev_hash) ; frontend/src/types/index.ts `SecurityLog` |
| DetectionRule | models/rule.py ; engine/detector.py (last_triggered, trigger_count) ; collection `detection_rules` |
| Alert | models/alert.py ; engine/detector.py (alert_id, status, investigation_notes, assigned_to) |
| AIAnalysis | models/ai.py ; ai_service.py (collection `ai_analyses`) |
| AuditLog | services/audit_service.py (structure dict, collection `audit_logs`) |
| Références | rule_id, server_id, alert_id, username (assigned_to / audit), evidence_log_ids |

## Figure 11 — Neo4j
| Élément | Source |
|---|---|
| Contraintes d'unicité IP.address, User.username, Server.server_id, SecurityEvent.id, Alert.id | db/neo4j.py `init_schema` |
| IP, Server, SecurityEvent, User + COMMUNICATED_WITH{timestamp}, OCCURRED_ON, GENERATED, ATTEMPTED_LOGIN{status,timestamp}, TARGETED_ON, INVOLVED_IN | db/neo4j.py `sync_log_event` (Cypher MERGE) |
| Alert + INVOLVES_IP, INVOLVES_USER, OCCURRED_ON | db/neo4j.py `sync_alert` |
| Alert.id = `_id` MongoDB (posé avant l'appel) | engine/detector.py puis `sync_alert` |
