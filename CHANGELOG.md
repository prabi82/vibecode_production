# Changelog

## 2.6.0 — 2026-12-31

- **F-01** cross-ref **F-07** on abuse-prone forms (retains 2.5.4 streaming Route Handler `HEAD` guidance)
- **F-05** extended: per-user/tenant **cache isolation**; **`Cache-Control: private, no-store`** on authenticated responses; **prompt purge or auth re-check** on access revoke (not TTL-only); idempotency keys retained in Pass criteria
- **F-07** new: server-verified bot control **in addition to** **F-01** / **D-05** on signup/reset/OTP/contact/waitlist/mail routes; post-failure challenge on login; default **Medium** when limits are solid, **High** only without limits **and** without bot control; aligned with **B-06**
- **H-05** extended: **cache store** auth + TLS for self-managed and **managed** (Upstash-style HTTPS/`rediss://` with token is Pass); unified N/A when no cache; config/IaC evidence over port scans
- **Section N — Performance and resilience:** eight checks (**N-01**–**N-08**); justified read caching only; text-asset compression; managed CDN counts with evidence; **INP** requires field/RUM (not lab Lighthouse); tighter N/A rules; proportionate **N-08**
- Phase 3 verdict: ordinary **N** misses do not outweigh security **NO-GO**; updated severity rubric; frontmatter and `findings.json` `schemaVersion` → 2.6.0 (**90** checklist items, sections A–N)

## 2.5.7 — 2026-12-30

- **G-01** PHP 8.2 security support ends **31 Dec 2026**; from **1 Jan 2027** treat 8.2 as EOL — plan **8.3+** on current patch floors ([PHP supported versions](https://www.php.net/supported-versions.php))
- **G-01** **Livewire** `livewire/livewire` ≥ **4.4.14** when on 4.3.2–4.4.13 ([GHSA-cj62-77f8-5j8p](https://github.com/livewire/livewire/security/advisories/GHSA-cj62-77f8-5j8p)); rotate `APP_KEY` and stored credentials if exposure suspected
- `findings.json` `schemaVersion` → 2.5.7 (**81** checklist items)

## 2.5.6 — 2026-12-23

- **G-01** PHP **17 Dec 2026**: add [CVE-2026-151070](https://www.cve.org/CVERecord?id=CVE-2026-151070) / [GHSA-2pc2-jj6q-5rph](https://github.com/advisories/GHSA-2pc2-jj6q-5rph) (`mysqlnd` `gb18030`)
- **G-01** `phpseclib/phpseclib` floors 1.0.33+ / 2.0.58+ / 3.0.60+ / 4.0.5+ ([GHSA-h5jj-mmf9-4f37](https://github.com/phpseclib/phpseclib/security/advisories/GHSA-h5jj-mmf9-4f37), [GHSA-r4vx-8c4x-f5m8](https://github.com/phpseclib/phpseclib/security/advisories/GHSA-r4vx-8c4x-f5m8))
- **G-01** WordPress: Bricksforge ≥4.1.1 ([CVE-2026-147724](https://www.cve.org/CVERecord?id=CVE-2026-147724)), WooCommerce Multiple Email Recipients ≥1.3.0 ([CVE-2026-144413](https://www.cve.org/CVERecord?id=CVE-2026-144413)), GiveWP ≥4.21.1.1 ([CVE-2026-147763](https://www.cve.org/CVERecord?id=CVE-2026-147763)); commercial plugin inventory note
- **D-05**: password-reset email only to verified stored address; no real reset tokens from preview/test endpoints for arbitrary users
- `findings.json` `schemaVersion` → 2.5.6 (**81** checklist items)

## 2.5.5 — 2026-12-18

- **G-01** Node runtime: **26.x ≥ 26.15.1** ([CVE-2026-143945](https://www.cve.org/CVERecord?id=CVE-2026-143945), [Node.js advisory](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability)); 22.x/24.x unchanged
- **G-01** PHP runtime (Laravel/WordPress/`composer.json`): **17 Dec 2026** floors 8.2.37+ / 8.3.38+ / 8.4.29+ / 8.5.14+ / 8.6.1+; 8.1 EOL; prefer PHP-FPM over mod_php ([AWS bulletin](https://aws.amazon.com/security/security-bulletins/2026-232-aws/), [PHP supported versions](https://www.php.net/supported-versions.php))
- **G-01** / **D-12**: **CVE-2025-29927** (Next.js middleware bypass) on [CISA KEV 16 Dec 2026](https://www.cisa.gov/news-events/alerts/2026/12/16/cisa-adds-22-known-exploited-vulnerabilities-catalog); reinforces 15.5.31+/16.5.2+ and handler-side auth
- `findings.json` `schemaVersion` → 2.5.5 (**81** checklist items)

## 2.5.4 — 2026-12-16

- **G-01** expanded: **Next.js** Dec 2026 security floor (`next` ≥15.5.31 / ≥16.5.2); unsupported **14.x** must major-upgrade; self-hosted `distDir` must not overlap publicly served static directories ([December 2026 Security Release](https://nextjs.org/blog/december-2026-security-release))
- **G-01** / **G-03**: **WordPress** plugin floors when present — Gravity Forms ≥3.2.3 (CVE-2026-121566); Popup Maker Core ≥1.25.0 + post–supply-chain compromise hygiene (remote admin-notice feed, Dec 2026)
- **A-05**: Server Action redirect chains must not bounce through app routes to external origins (GHSA-4f2j-f7g9-g3gf)
- **D-12** tightened: Next.js Proxy/middleware is not an auth boundary; duplicate query parameters vs middleware matchers (GHSA-v3w4-h9c5-whmh)
- **F-01**: streaming Route Handler `HEAD` abuse controls (GHSA-88fg-wmqf-r2vf); patch via G-01
- `findings.json` `schemaVersion` → 2.5.4 (**81** checklist items)

## 2.5.3 — 2026-12-15

- **A-01** extended: Supabase/PostgREST **views** (`security_invoker`) and **`SECURITY DEFINER`** functions (`search_path`, caller checks, grant review)—not only table RLS
- **A-04** / **C-02**: prototype-pollution keys on JSON merge; ReDoS-safe validation (length before regex, no user-built regex)
- **B-05** extended: WebSocket `Origin` allowlist and authenticated upgrade
- **C-05** / **D-15**: GraphQL alias and batch caps (cross-ref)
- **D-05** / **F-01** / **F-02**: trusted-proxy client IP for limits; constant-time secret/code/webhook compare
- **D-06** tightened: JWT verify uses pinned algorithm allowlist
- **D-11** generalized: any OAuth/OIDC provider; link accounts by provider + immutable subject (`sub`, or Entra `oid` + `tid`); verified email only
- **D-14** new: CSPRNG for security tokens and unguessable IDs (≥128-bit long-lived)
- **D-15** new: single-use TOTP/backup codes (RFC 6238 §5.2); GraphQL alias/batch limits for rate-limit accounting
- **F-01** expanded: rate-limit keys must not trust spoofable `X-Forwarded-For`; prefer per-user keys
- Phase 3 severity rubric updated; `findings.json` `schemaVersion` → 2.5.3 (**81** checklist items)

## 2.5.2 — 2026-12-14

- **K-05** new: Vite/Webpack/Next dev servers must not bind to the WAN on reachable hosts (CISA KEV CVE-2026-140097 / Vite GHSA-p4f5-76q4-ffq7); production must serve builds only
- **E-05** tightened: secrets scan must cover **full git history**; rotate at provider after exposure; private repo does not revoke keys
- **J-01** tightened: cloud LLM/API keys need application restrictions and budget/quota alerts; cross-ref history rotation
- **G-01** expanded: prioritize CISA KEV items; Laravel 12.76.0+/13.46.0+, Filament forms 3.3.62+, patched Node LTS runtime when self-hosted
- Phase 0 Vite signal row; Phase 2 repo probes use history-aware gitleaks/trufflehog (removed `--no-git`-only scan); Phase 3 severity rubric updated; `findings.json` `schemaVersion` → 2.5.2; checklist item count **79**

## 2.5.1 — 2026-12-07

- **F-04** tightened: server-side quantity bounds (integer ≥ 1, max cap), atomic coupon/promo validation and redemption, paid/fulfilled status only via verified webhook (**F-02**) or server payment lookup — not client `/paid` routes
- **D-05** tightened: OTP, magic-link, and email/SMS verification codes short-lived, single-use, attempt-limited, and rate-limited per account/IP
- Phase 3 severity rubric updated; `findings.json` `schemaVersion` → 2.5.1 (still **78** checklist items)

## 2.5.0 — 2026-11-09

- **F-04** strengthened: checkout uses server-side price lookup (plan/Price ID + quantity); ignore client `amount`/`discount`; verify paid amount on webhooks — default **Critical** for client-controlled price
- **F-06** new: server-side entitlement enforcement (no `localStorage` / client `isPro`; webhook-backed subscription) — default **High**
- **F-01** expanded: per-user/per-IP quotas and per-recipient cooldown on invite, contact, and other outbound email/SMS sends
- **A-01** / **E-02** clarified: Supabase **anon** key in the frontend is expected; findings are missing/permissive RLS or **service_role** / secrets in client code
- Phase 3 severity rubric updated; `findings.json` `schemaVersion` → 2.5.0; checklist item count **78**

## 2.4.0 — 2026-11-08

- **Section M — Testing and release readiness:** four checks (M-01–M-04) for enforced CI/CD release gates, meaningful unit/integration tests, repeatable e2e on critical journeys (staging/sandbox only), and documented performance budgets with repeatable measurement — with explicit cross-refs to G-02, K-01, K-03, and I-01 so SCA/lockfile/rollback are not mistaken for app test coverage
- Phase 2 repo probes for workflow/test filenames; Phase 3 severity rubric references M failures; `findings.json` `schemaVersion` → 2.4.0
- Skill item count **77** (sections A–M)

## 2.3.0 — 2026-11-04

- **Section L — Legal and compliance:** eight code- and site-verifiable checks (L-01–L-08) for privacy-policy accuracy, AI/subprocessor disclosure, real deletion, truthful marketing, subscription cancel parity, trial billing notice, and safe consumer AI chat — with typical-exposure framing (not legal advice) and a recurring policy review reminder
- Phase 2 adds a polite `/privacy` probe; Phase 3 severity rubric references L failures; `findings.json` `schemaVersion` → 2.3.0

## 2.2.1 — 2026-10-08

- **F-01** strengthened: rate limits on public ID/search reads (cache-penetration / DB miss floods), per-IP and per-user keys, short TTL negative caching when a cache layer exists; Bloom filters noted as optional only
- Phase 3 **Medium** severity: unlimited public lookups without limits (F-01)

## 2.2.0 — 2026-10-03

Eight additional vibe-coded production checks:

- **A-07** — RLS own-row updates cannot mutate privileged columns (`role`, `plan`, `credits`, `is_admin`, etc.); Pass requires second-account verification
- **A-08** — Separate public uploads from private backups/config; signed URLs with expiry; access logging
- **B-06** — No third-party scripts on login, checkout, or admin (CSP elsewhere does not satisfy)
- **C-06** — Transactional email: user-controlled fields rendered as text, not raw HTML
- **D-12** — Per-handler auth; middleware matcher gaps (Next.js API routes, path variants)
- **D-13** — PKCE required for public/mobile OAuth clients (not optional with `state` alone)
- **E-06** — Server Components / APIs select only fields the UI needs (no password hash leakage)
- **J-04** — Agents use scoped short-lived credentials, human approval for prod side effects, per-session audit logs
- Severity rubric updated for the new failure modes

## 2.1.0 — 2026-10-03

Google Sign-In / OAuth production checks in section D (common vibe-coded mistakes):

- **D-08** — Google OAuth redirect URI allowlist (Console + server-side validation)
- **D-09** — OAuth `state` (and PKCE where applicable) on authorization callback
- **D-10** — Minimum Google OAuth scopes for sign-in-only flows
- **D-11** — Server-side Google ID token verification (`iss`, `aud`, `exp`, signature, `email_verified`)
- **D-06** narrowed to app-issued JWTs; hunt strings extended for Google OAuth
- Severity rubric: unverified ID token / client-trusted identity → Critical; missing `state` or open redirect URI handling → High

## 2.0.0 — 2026-09-20

Expanded the 19-item vibe-coded security checklist into a stack-aware production-readiness skill (~50 items).

- Frontmatter: `name: vibecode-production`, version, compatibility, sibling-skill routing
- Phase 0 stack detection (Next.js, Supabase, Firebase, Laravel, Django/Flask, Rails, Workers, Vercel/Netlify)
- Original 19 checks preserved and tagged `(orig N)`
- New domains: transport/headers/CSRF, session/JWT/OAuth, mass assignment, open redirects, SSRF/GraphQL, storage/service-role keys, secrets scanning, webhook replay, payments/idempotency, lockfile and slopsquatting, CDN SRI, origin/admin/SSH exposure, backups/PII/env split, LLM keys and prompt injection, audit/alerting/rollback, vibe-coding leftovers
- Phase 2 polite live-URL and repo probes
- Phase 3 severity rubric and GO / CONDITIONAL GO / NO-GO verdict
- Report template `VIBECODE-PRODUCTION.md` plus optional `findings.json`

## 1.0.0

Original 19-item checklist: RLS, CORS, parameterized SQL, email verify, tokens out of localStorage, hide `.env`, validate inputs, protect admin routes, disable debug, server-side secrets, security review pass, rate limits, file uploads, redact logs, hash passwords, webhook signatures, server-side permissions, XSS, update dependencies.