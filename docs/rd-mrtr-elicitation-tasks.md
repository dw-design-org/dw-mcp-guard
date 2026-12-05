# R&D — MRTR / Elicitation et extension Tasks (MCP 2026-07-28)

*Note du 2026-11-27, `dw-mcp-guard` v0.5.0. Rien ici n'est implémenté : c'est l'analyse et le plan.*

## Ce que dit la révision 2026-07-28

- **Plus de requêtes serveur → client.** `elicitation/create`, `sampling/createMessage` et `roots/list` ne sont plus envoyés par le serveur sur un flux. À la place, **MRTR** (*Multi Round-Trip Requests*, SEP-2322) : un `tools/call` peut répondre `resultType: "input_required"` avec `inputRequests` (clé → requête d'elicitation/sampling/roots) et un `requestState` opaque. Le client remplit les demandes puis **renvoie la requête d'origine** (nouvel `id`) avec `inputResponses` et le `requestState` inchangé.
- **Le serveur reste sans état** : tout le contexte voyage dans `requestState`, qui doit être protégé en intégrité (HMAC/AEAD), lié au principal, à une durée de vie et à la requête d'origine (méthode et empreinte des paramètres), à **usage unique côté serveur**, et traité comme une donnée hostile.
- **Tasks** sort du cœur et devient l'extension `io.modelcontextprotocol/tasks` (déclarée dans `capabilities.extensions`) : `tasks/get` remplace l'attente bloquante `tasks/result`, `tasks/update` est ajouté, `tasks/list` est supprimé, et un serveur peut renvoyer un identifiant de tâche sans qu'on le lui demande.
- Un serveur ne doit **pas** demander un type d'entrée que le client n'a pas déclaré dans `clientCapabilities`. Sinon : `-32021 MissingRequiredClientCapability`.

## Analyse sécurité : l'elicitation n'est pas une validation humaine

Le client MCP qui répond à une elicitation est **l'application hôte de l'agent**. Dans nos déploiements, c'est un agent autonome qui peut répondre tout seul, ou dont l'interface peut être manipulée par une injection de prompt. Une réponse `accept` ne prouve donc pas qu'un humain a validé.

**Décision : l'elicitation ne remplace jamais le HITL hors bande.** Les mutations restent soumises à `WebhookHitlAdapter` (Teams, Slack, n8n, ITSM) ou à une validation humaine hors bande dédiée. Aucun mécanisme MRTR ne doit pouvoir déclencher une mutation.

Usages acceptables, sans effet de bord :

1. **Lever une ambiguïté** avant une lecture (« quel service : `erp` ou `erp-test` ? »), avec un schéma `enum` fermé.
2. **Paramètres manquants** non sensibles (fenêtre temporelle d'un rapport).

## Esquisse d'implémentation (si un client le justifie)

- `ToolOutcome.input_required = {"clé": {"method": "elicitation/create", "params": {...}}}` → le noyau émet `resultType: "input_required"` **uniquement** si la requête est en 2026-07-28 et que le client a déclaré `elicitation` dans `clientCapabilities` (sinon `-32021`).
- `requestState` = `base64url(nonce ‖ exp ‖ sha256(client_id ‖ méthode ‖ nom de l'outil ‖ arguments canoniques) ‖ données d'état) ‖ HMAC-SHA256`, avec une clé serveur dédiée et une durée de vie courte (≤ 10 min). À la relance : vérifier le HMAC et l'expiration, recalculer l'empreinte sur les paramètres reçus, rejeter un nonce déjà vu (cache borné jusqu'à l'expiration). Les `inputResponses` repassent par la validation `inputSchema` de la sous-demande et par `OutputGuard` avant d'atteindre le handler.
- Les réponses d'elicitation sont des données non fiables : jamais réinjectées telles quelles dans une sortie marquée « fiable ».

## Tasks : où ça servirait

Les actions longues validées hors bande (par exemple une mise à jour avec sauvegarde préalable) suivent déjà ce schéma : une référence opaque (`hitl_ref`) puis du polling (`check_status`). L'extension Tasks le standardiserait :

- l'appel renvoie un identifiant de tâche, et `tasks/get` fait le travail actuel de `check_status` ;
- la tâche n'est créée qu'**après** validation humaine. Une tâche « en attente d'approbation » ne doit rien exécuter.

**Prérequis avant d'implémenter** : un client réel qui supporte l'extension (support client à vérifier) et un schéma figé de l'extension. On réévaluera quand l'un des deux sera disponible. D'ici là, `hitl_ref` + `check_status` restent le contrat.

## Synthèse

| Sujet | Décision |
|---|---|
| Elicitation pour approuver une mutation | **Non**, jamais (le canal est contrôlé par l'agent) |
| Elicitation pour lever une ambiguïté en lecture | Possible via MRTR, avec un `requestState` HMAC à usage unique |
| Sampling, Roots | Hors périmètre (serveur d'outils uniquement ; Roots et Sampling sont dépréciés) |
| Extension Tasks | Plus tard : quand un client la supportera, mappée sur `hitl_ref` après approbation |
