# Blueprint PME — Architecture Agentique DW Design (`dw-mcp-guard`)

Socle portable, déterministe et sans dépendance externe Python (`stdlib` uniquement) pour exposer des outils métiers/infra à des agents IA (Claude Code, Codex, Antigravity, etc.) chez les clients PME de **DW Design**, avec une isolation stricte par déploiement.

## 1. Séparation stricte des 3 couches

1. **Intelligence (LLM client / orchestrateur)** : poste client ou passerelle LiteLLM dédiée, configurable en mode `text-only` (petits modèles locaux) ou `dual` (`content` + `structuredContent` JSON pour clients structurés).
2. **Expertise & Garde-fou (`dw-mcp-guard`)** :
   - `ScopedBearerAuth` : jetons SHA-256 hachés en JSON (`0640`), révocation immédiate, zéro secret en clair, `SlidingWindowRateLimiter` par client.
   - `GuardPolicy` : configuration propre au client (verbes, budgets, opérateur, agent, motifs), injectée — aucun nom ni verbe spécifique à un environnement interne dans le noyau.
   - `OutputGuard` : blocage fail-closed (texte ET `structuredContent.data`), masquage de secrets/clés PEM, redaction PII activable (`enable_pii_redaction=True`), neutralisation d'injections de prompt sur logs/données externes.
   - `CircuitBreaker` : coupe-circuit anti-boucle après 2 échecs consécutifs sur la même cible.
   - `WebhookHitlAdapter` : validation humaine hors bande, HTTPS uniquement, requêtes signées HMAC-SHA256, gabarits Teams et Slack, n8n ou ITSM client (le serveur MCP ne détient aucun droit d'exécution autonome sans référence approuvée). L'elicitation MCP ne remplace **jamais** cette validation (voir `docs/rd-mrtr-elicitation-tasks.md`).
   - Schémas : `inputSchema` validé avant le handler (`strict` / `log` / `off`), `outputSchema` publié et respecté (sortie non conforme bloquée).
   - OAuth 2.1 (optionnel) : métadonnées RFC 9728 (`ProtectedResourceMetadata`), défis `WWW-Authenticate`, `IntrospectionVerifier` RFC 7662 avec audience RFC 8707 obligatoire.
   - `GuardTelemetry` : métriques Prometheus (`/metrics` sur `127.0.0.1`) + journal structuré compatible Grafana/Loki.
3. **Exécution client** : connecteurs locaux du SI client derrière profils séparés (`/mcp/ro` lecture seule vs `/mcp/ops` avec HITL).

## 2. Isolation & Déploiement chez un client PME

- **Zéro mutualisation de données** : aucune instance PME ne partage de base, de stockage ou de jeton avec une autre instance.
- **Source** : dépôt autonome `dw-mcp-guard` (Apache-2.0), installé par version figée (tag ou sous-module Git).
- **Dépendances Python** : aucune (Python `>= 3.11`, stdlib uniquement). Empreinte **mesurée** : ≈ 30 MiB RSS pour le serveur de référence en HTTPS avec 2 profils, sous Python 3.14 (la stdlib `ssl` + `http` pèse déjà ≈ 22 MiB). Le test de bout en bout impose un budget de 40 MiB. À faire tourner sous `systemd` avec `ProtectSystem=strict` et `NoNewPrivileges=yes` dès que l'exécuteur n'utilise pas `sudo`.
- **Transport** : Streamable HTTPS natif TLS 1.2+ (`ssl_context`) ou derrière reverse-proxy TLS sur réseau privé/VPN, ou `stdio` sur SSH. Jamais de Bearer en HTTP clair hors poste local.
- **Protocole** : serveur compatible avec les deux générations. Les clients 2024-11-05 → 2025-06-18 passent par `initialize`. Les clients **2026-07-28** sont sans état : `server/discover`, `_meta` dans chaque requête, en-têtes `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` vérifiés, `resultType`, pas de `Mcp-Session-Id`. La progression part en SSE sur la réponse de la requête, et la fermeture du flux vaut annulation (`notifications/cancelled` en stdio).

## 3. Déploiement de référence (testé)

`examples/pme_server.py` est le déploiement de référence : profils `/mcp/ro` et `/mcp/ops`, politique PME (`l'équipe IT`, messages FR, PII masquées), HITL par webhook signé, métadonnées OAuth, métriques sur `127.0.0.1`.

```bash
python3 examples/pme_server.py --tokens /etc/dw-mcp/tokens.json \
    --host 10.0.0.5 --tls-cert /etc/dw-mcp/cert.pem --tls-key /etc/dw-mcp/key.pem \
    --hitl-url https://n8n.client.fr/webhook/approval --hitl-secret-file /etc/dw-mcp/hitl.key \
    --resource https://mcp.client.fr --authorization-server https://login.client.fr
```

`tests/test_blueprint_e2e.py` lance ce serveur en vrai processus, puis vérifie :

- un client ancien et un client 2026-07-28 ;
- la progression SSE ;
- le refus d'une entrée invalide ;
- le 403 avec défi `insufficient_scope` ;
- la signature du webhook HITL vérifiée côté récepteur ;
- l'absence de secret en sortie ;
- TLS seul (HTTP en clair refusé) ;
- les métriques ;
- le budget RSS.
