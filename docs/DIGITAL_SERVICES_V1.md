# WAJHAT DIGITAL SERVICES — V1.0

Owner approval: 2026-12-02. Goal: first paid online customer, not feature count.

## Commercial scope
- Arabic-first responsive RTL storefront, retain Wajhat identity, service catalog, truthful portfolio, clear scope and written contact / request intake.
- Initial services: Excel/VBA, manufacturing cost models, PDF-to-Excel, engineering quantity takeoffs and visualization, preliminary feasibility studies. Prices and deadlines remain proposals until owner approval.
- Written-only customer communication; no phone meetings or personal-network dependency. Acquire customers online; respect marketplace rules.
- Launch in increments: storefront and written intake first; constrained website assistant next; email and WhatsApp integration after verification. Manual written fallback whenever AI unavailable.

## Governance
- Baseline main commit: 1c1a06788ad50200ce29f7d48bfb24d4f2a71017. Preserve existing site and developer functions. No main changes, merge, production deployment or sensitive changes without explicit owner approval. Work on chatgpt/digital-services-v1.
- Archive legacy experience behind server-side authorization, not CSS or obscurity. Audit direct/static URLs, APIs and developer 2FA; do not expose secrets or customer files. No production cutover until access controls and rollback tested.
- Existing subscriptions and reported $5 API balance only; no new paid services or auto-reload without approval. Balance expiry shown as 2027-01-01; verify before launch. Server-side API credentials only, rate limits and app-level cost ceiling; no secret in source or browser.
- WhatsApp existing business number: verify official coexistence eligibility before migration; preserve current account and chats. No automatic sending before approved rules and integration test.
- AI must identify itself, use approved catalog, never invent prices or commitments, escalate exceptions, and never confirm payments without verification. Owner approves final technical deliverables and exceptional commitments.

## Release gates
1. Inspect legacy routes/auth and record rollback baseline.
2. Build preview storefront, written intake and mobile/desktop UX.
3. Validate security, accessibility, intake, and fallback; test legacy authorization and unchanged admin workflow.
4. Verify assistant budget, data minimization, abuse protection, approved knowledge and escalation.
5. Owner approves commercial catalog, preview and launch. Measure first verified paid order.

## Checkpoint
Branch created from main; charter only. No UI, security migration, assistant, integrations or production deployment completed yet. Existing Factory MINI project remains independent.
