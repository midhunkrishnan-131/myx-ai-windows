# API endpoint reference

This file lists the `/api/v1` routes that the current code actually registers. It is a catalog of method, path, purpose, authentication, CSRF handling, and role. It does not replace the frontend contract or the security matrix.

- Frontend service mapping, cookie and CSRF client contract: [API_INTEGRATION.md](../API_INTEGRATION.md)
- Route authorization, rate limiting, and tenant-isolation matrix: [API_SECURITY_MATRIX.md](../API_SECURITY_MATRIX.md)

Those two guides describe intended client and security behavior. Where a row below disagrees with either guide, this file follows the route and middleware source.

## How the two servers expose `/api/v1`

The repository runs two HTTP APIs. They share a path prefix and do not share middleware.

| Server | Source | Listen address in code |
| --- | --- | --- |
| Integrated Express server | `server.ts` | `FRONTEND_PORT`, or `3000` when that variable is unset |
| FastAPI service | `backend/app/main.py` plus `backend/app/routers/` | `PORT` in `backend/app/core/config.py` defaults to `8000` |

Express registers 56 `/api/v1` handlers. Two of those handlers bind two paths each, so the Express catalog has 58 paths. FastAPI registers 4 routes on the app object and 19 routes on the `assessments`, `ai_copilot`, and `wifi_lab` routers (23 FastAPI routes). FastAPI also serves OpenAPI UI at `/api/docs` and `/api/redoc`.

Express is the server that implements sessions and roles. FastAPI route functions do not declare `Depends(...)` auth, CSRF, or role checks.

## Express authentication, CSRF, and roles

These rules come from `server.ts`.

**Session.** `requireAuth` reads a Bearer token from `Authorization`, or the `myx_session` cookie. A missing token, unknown session, missing user, or inactive user returns `401`. On success it sets `req.user` and `req.session`, and it writes the session CSRF value on the `X-CSRF-Token` response header.

**Roles.** `requireRole([...])` returns `401` when `req.user` is missing and `403` when `user.role` is not in the allowed list. The role names used on routes are `ADMIN`, `SECURITY_ANALYST`, and `VIEWER`. A route that uses `requireAuth` and does not call `requireRole` accepts any authenticated role, including `VIEWER`.

**CSRF middleware.** Every `/api/v1` request passes through `app.use('/api/v1', requireCsrf)`.

- `GET`, `HEAD`, and `OPTIONS` skip the token check.
- The middleware also skips the check when `req.path` is `/api/v1/auth/login`, `/api/v1/auth/register`, `/api/v1/auth/forgot-password`, `/api/v1/auth/reset-password`, or `/api/v1/windows-agent/enroll`. Because this middleware is mounted at `/api/v1`, Express sets `req.path` to the remainder of the URL (for example `/auth/login`). Those five full-path comparisons therefore do not match the mounted path.
- If `req.session` is unset, the middleware calls `next()` and does not inspect `X-CSRF-Token`.
- If `req.session` is set, a missing or non-matching `X-CSRF-Token` returns `403`.

`req.session` is assigned only inside `requireAuth`. That function runs as route middleware after the global `requireCsrf` mount. No earlier `/api/v1` middleware assigns `req.session`. On the request path as written, the CSRF token comparison is not reached.

The CSRF column below records what the middleware is written to do for that method and path. It is not a claim that a live request currently fails without the header.

## Express endpoints

Column meanings:

- **Auth:** `Public` means the handler has no `requireAuth`. `Session` means `requireAuth`.
- **CSRF:** `Skipped (GET)` means `requireCsrf` returns immediately for GET. `Exempt path in requireCsrf` means the source lists that full path as exempt. `Checked only if req.session is set` means the method is state-changing and the path is not in the exempt list.
- **Role:** the `requireRole` argument, an extra check inside the handler, or `Any authenticated role` when only `requireAuth` is present.

### Health, bootstrap, settings, and reset

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/health` | Returns product, edition, version, OS support, active Windows agent count, and whether Gemini or failover keys are set. `mode` is `LIVE_BACKEND`. | Public | Skipped (GET) | None |
| `GET` | `/api/v1/bootstrap` | Returns platform state. Integration secrets are masked. User records omit password hashes. Audit logs are full for `ADMIN`, filtered for `SECURITY_ANALYST`, and empty for `VIEWER`. | Session | Skipped (GET) | Any authenticated role |
| `POST` | `/api/v1/system/reset` | Clears in-memory targets, assessments, findings, reports, and AI sessions, then writes an audit event. | Session | Checked only if `req.session` is set | `ADMIN` |
| `GET` | `/api/v1/settings` | Returns the in-memory settings object. | Session | Skipped (GET) | Any authenticated role |
| `PATCH` | `/api/v1/settings` | Updates `themeMode`, `labTargetsAllowed`, `timeoutSec` (2–30), `maxRedirects` (0–5), and `maxConcurrentScans` (1–10). | Session | Checked only if `req.session` is set | `ADMIN` |

### Authentication

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/auth/register` | Creates an account. Requested role `VIEWER` is kept; any other requested role becomes `SECURITY_ANALYST`. `ADMIN` is never assigned here. | Public | Exempt path in `requireCsrf` | None |
| `POST` | `/api/v1/auth/login` | Checks email and password, applies per-IP and per-email attempt limits, creates a server session, and sets the session cookie. The JSON body includes `requires2FA` from `user.totp_enabled`. | Public | Exempt path in `requireCsrf` | None |
| `POST` | `/api/v1/auth/rotate-password` | Verifies the current password, stores a new hash, revokes existing sessions, and issues a new session. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/auth/forgot-password` | Rate-limited reset request. The response is the same whether or not the email exists. | Public | Exempt path in `requireCsrf` | None |
| `POST` | `/api/v1/auth/reset-password` | Consumes a single-use reset token, stores a new password hash, and revokes that user's sessions. | Public | Exempt path in `requireCsrf` | None |
| `POST` | `/api/v1/auth/verify-2fa` | Accepts `code`. Rejects a value shorter than 6 characters. A longer value returns `verified: true`. The handler does not load a TOTP secret. | Public | Checked only if `req.session` is set | None |
| `POST` | `/api/v1/auth/logout` | Destroys the session for the Bearer token or `myx_session` cookie when one is present, and clears the auth cookie. The handler does not call `requireAuth`. | Public | Checked only if `req.session` is set | None |
| `GET` | `/api/v1/auth/me` | Returns the signed-in user profile from the server session. | Session | Skipped (GET) | Any authenticated role |

### Authorized targets

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/targets` | Returns the in-memory authorized-target list. | Session | Skipped (GET) | Any authenticated role |
| `POST` | `/api/v1/targets` | Registers a target after the SSRF guard. Creates a verification token. `ADMIN_LAB_APPROVAL` auto-verifies only when the caller is `ADMIN`. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `POST` | `/api/v1/targets/:id/verify` | Verifies ownership with DNS TXT, an HTTP `/.well-known/myx-challenge.txt` fetch, or lab approval. Lab approval inside the handler requires `ADMIN`. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST`; lab approval also requires `ADMIN` in the handler |
| `DELETE` | `/api/v1/targets/:id` | Removes the target from the in-memory list and writes an audit event. | Session | Checked only if `req.session` is set | `ADMIN` |

### Assessments

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/assessments/run` | Stores a completed assessment payload after the SSRF guard. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `POST` | `/api/v1/assessments/scan-website` | Runs a website header scan. Forwards to FastAPI at `http://127.0.0.1:8000` when that call succeeds; otherwise uses the Express scanner. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `POST` | `/api/v1/assessments/website/run` | Runs a website assessment for a target id or URL. Same FastAPI forward and Express fallback as `scan-website`. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `GET` | `/api/v1/assessments/history` | Returns paginated assessment history with search, module, and score filters. | Session | Skipped (GET) | Any authenticated role |
| `GET` | `/api/v1/assessments/compare` | Compares two assessment ids from query parameters `base_id` and `target_id`. | Session | Skipped (GET) | Any authenticated role |
| `GET` | `/api/v1/assessments/:id/pdf` | Returns an assessment PDF. Tries FastAPI first, then a local ReportLab helper. | Session | Skipped (GET) | Any authenticated role |
| `POST` | `/api/v1/assessments/network/scan` | Runs a bounded TCP scan for `targetHost`, with an optional profile and custom ports. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `POST` | `/api/v1/assessments/network/run` | Runs the same network scan for a registered `target_id`, falling back to the raw id as the host. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |

Express does not register `GET /api/v1/assessments` or `GET /api/v1/assessments/:id`. Those two paths exist on FastAPI only.

### Windows agent

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/windows-agent/enroll` | Adds a Windows agent record and seeds inventory and posture entries from built-in sample structures. | Session | Exempt path in `requireCsrf` | `ADMIN`, `SECURITY_ANALYST` |
| `POST` | `/api/v1/windows-agent/:id/revoke` | Marks the matching agent `REVOKED` and writes an audit event. | Session | Checked only if `req.session` is set | `ADMIN` |

### Wi-Fi auditor and Wi-Fi lab

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/auditors/wifi/runs` | Returns the in-memory Wi-Fi network list. | Session | Skipped (GET) | Any authenticated role |
| `POST` | `/api/v1/auditors/wifi/scan` | Collects local Windows WLAN networks and replaces the in-memory list. | Session | Checked only if `req.session` is set | Any authenticated role |
| `GET` | `/api/v1/wifi/profiles` | On `win32`, lists saved WLAN profiles from `netsh wlan show profiles`. On other platforms the list stays empty. | Session | Skipped (GET) | Any authenticated role |
| `POST` | `/api/v1/wifi/recover-password` | On `win32`, reads a saved profile key with `netsh` and returns it in the response body. The handler does not persist that value. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/wifi/audit-password` | Scores a password offline and returns the audit object. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/wifi/generate-password` | Generates a passphrase of length 8–64 (default 16) and returns an offline audit of it. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/wifi/analyze-network` | Builds a defensive posture result from SSID, protocol, cipher, WPS flag, and optional password score. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/wifi/export-pdf` | Forwards the body to FastAPI `POST /api/v1/wifi/export-pdf`. If that call fails, returns a JSON fallback instead of a PDF. | Session | Checked only if `req.session` is set | Any authenticated role |

### LinkGuard and DNS analyzer

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/linkguard/inspect` | Runs lexical URL analysis, then optional reputation enrichment. Same handler as the intelligence path. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/intelligence/linkguard/analyze` | Same handler as `/api/v1/linkguard/inspect`. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/analyzers/dns` | Parses `spfRaw` and `dmarcRaw` strings. The handler does not perform live DNS lookups. | Session | Checked only if `req.session` is set | Any authenticated role |

### Findings

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `PATCH` | `/api/v1/findings/:id/status` | Sets finding status from `newStatus` and appends a finding audit-trail entry. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `PATCH` | `/api/v1/findings/:id/assign` | Sets `assigned_analyst_email` from the request body. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `POST` | `/api/v1/findings/:id/comments` | Appends a comment. A retest note can set status to `Fixed` or `Reopened`. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/findings` | Inserts a finding from the request body and assigns a generated id and finding code. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |

Express does not register `GET /api/v1/findings`.

### AI analyst and copilot

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/ai/analyst/message` | Handles an analyst chat turn for `sessionId` and `promptText`, including greeting short-circuit and model failover. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/ai/copilot/explain-finding` | Returns a structured explanation for a finding payload in beginner or technical mode. This Express handler builds the explanation locally. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/ai/posture-briefing` | Builds an executive briefing from open findings. Uses Gemini when `GEMINI_API_KEY` is set. | Session | Checked only if `req.session` is set | Any authenticated role |
| `POST` | `/api/v1/ai/remediate-finding` | Returns a remediation explanation and script for `findingId`, with model failover when configured. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `POST` | `/api/v1/ai/generate-report-section` | Drafts a report section for `reportId` and `sectionId`. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `POST` | `/api/v1/ai/rag/ingest` | Adds an in-memory RAG document record from `title`, `sourceType`, and `reference`. | Session | Checked only if `req.session` is set | `ADMIN` |

Express does not register `/api/v1/ai/copilot/chat` or `/api/v1/ai/copilot/executive-summary`. Those paths exist on FastAPI only.

### Reports

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/reports/:id/pdf` | Same handler as `GET /api/v1/assessments/:id/pdf`. | Session | Skipped (GET) | Any authenticated role |
| `PATCH` | `/api/v1/reports/:reportId/sections/:sectionId` | Saves `contentMarkdown` on a report section and marks it `HUMAN_EDITED`. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `POST` | `/api/v1/reports/:reportId/approve` | Marks the report `APPROVED`, records the approver, and writes an audit event. | Session | Checked only if `req.session` is set | `ADMIN` |
| `POST` | `/api/v1/reports/import-scanner` | Stores an import record from `scannerType`, `filename`, and `fileSizeBytes`. The Express handler does not parse the uploaded file. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |

### Integrations, admin users, and export

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/integrations/:provider/secret` | Marks a provider configured and stores a masked suffix of `rawSecret`. The response returns the integrations list, not the raw secret. | Session | Checked only if `req.session` is set | `ADMIN` |
| `POST` | `/api/v1/integrations/:provider/test` | Updates the in-memory provider status from whether a secret is already marked configured. | Session | Checked only if `req.session` is set | `ADMIN`, `SECURITY_ANALYST` |
| `PATCH` | `/api/v1/admin/users/:userId/role` | Sets `newRole` on the org user and persisted user record, then revokes that user's sessions. | Session | Checked only if `req.session` is set | `ADMIN` |
| `PATCH` | `/api/v1/admin/users/:userId/toggle-active` | Flips `is_active` on the org user and persisted user record, then revokes that user's sessions. | Session | Checked only if `req.session` is set | `ADMIN` |
| `GET` | `/api/v1/export/project-zip` | Reads the packaged project zip and returns filename, size, SHA-256, and base64 content. | Session | Skipped (GET) | `ADMIN` |
| `GET` | `/api/v1/export/project-zip-binary` | Sends the same zip as a file download. | Session | Skipped (GET) | `ADMIN` |

## FastAPI endpoints

FastAPI mounts CORS middleware that allows the `Authorization` and `X-CSRF-Token` request headers. No FastAPI route, router, or app middleware reads a session cookie, Bearer token, CSRF header, or user role. For every FastAPI route below:

- **Auth:** not specified in code
- **CSRF:** not specified in code
- **Role:** not specified in code

`backend/app/routers/ai_copilot.py` imports `Depends` and does not use it. Database models include `roles` and `user_sessions`; those tables are not consulted by these route functions.

### App routes in `backend/app/main.py`

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/health` | Returns product metadata, `mode: LIVE_FASTAPI`, database kind, and which AI provider keys are set. | not specified in code | not specified in code | not specified in code |
| `GET` | `/api/v1/settings` | Returns the in-process settings object. | not specified in code | not specified in code | not specified in code |
| `PATCH` | `/api/v1/settings` | Updates theme, lab-target flag, timeout, redirect limit, and concurrent-scan limit in process memory. | not specified in code | not specified in code | not specified in code |
| `GET` | `/api/v1/bootstrap` | Returns settings, in-memory targets, assessments, and findings, plus empty lists for agents, Wi-Fi, reports, users, and audit logs. | not specified in code | not specified in code | not specified in code |

### Assessments router (`prefix="/api/v1/assessments"`)

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/assessments/scan-website` | Scans `targetUrl`, `target_url`, or `target` and returns the run, findings, and in-memory targets. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/assessments/website/run` | Resolves a URL from `target_id` or body URL fields, then runs the same website scan. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/assessments/run` | Inserts the request body into the in-memory assessment list and returns `201`. | not specified in code | not specified in code | not specified in code |
| `GET` | `/api/v1/assessments/history` | Returns filtered, sorted, and paginated in-memory assessments. Query parameters include `limit`, `offset`, `search`, `score_min`, `score_max`, `module`, `sort_by`, and `sort_order`. | not specified in code | not specified in code | not specified in code |
| `GET` | `/api/v1/assessments/compare` | Compares two assessments using query parameters `base_id` and `target_id`. | not specified in code | not specified in code | not specified in code |
| `GET` | `/api/v1/assessments/{assessment_id}/pdf` | Builds a ReportLab PDF for the matching in-memory assessment. | not specified in code | not specified in code | not specified in code |
| `GET` | `/api/v1/assessments/{assessment_id}` | Returns one in-memory assessment by id. | not specified in code | not specified in code | not specified in code |
| `GET` | `/api/v1/assessments` | Returns the full in-memory assessment list. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/assessments/network/scan` | Runs a bounded TCP scan for the host in the request body. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/assessments/network/run` | Runs the network scan, preferring the in-memory target value when `target_id` matches. | not specified in code | not specified in code | not specified in code |

### AI copilot router (`prefix="/api/v1/ai/copilot"`)

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/v1/ai/copilot/chat` | Runs the agentic hybrid RAG orchestrator for `query`, with optional session, org, mode, findings, and retrieval inputs. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/ai/copilot/explain-finding` | Returns a structured finding explanation for `finding` and optional `mode`. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/ai/copilot/executive-summary` | Builds an executive summary and follow-up prompts from `assessmentRun` and `findings`. | not specified in code | not specified in code | not specified in code |

### Wi-Fi lab router (`prefix="/api/v1/wifi"`)

| Method | Path | Description | Auth | CSRF | Role |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/v1/wifi/profiles` | Discovers saved Wi-Fi profiles through the Wi-Fi service helper. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/wifi/recover-password` | Recovers a saved local Wi-Fi password for `ssid` and returns it in the response. The router comment states the value is not persisted. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/wifi/audit-password` | Scores `password` offline. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/wifi/generate-password` | Generates a passphrase of length 8–64 (default 16) and returns an offline audit of it. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/wifi/analyze-network` | Analyzes SSID, protocol, cipher, WPS flag, and optional password score. | not specified in code | not specified in code | not specified in code |
| `POST` | `/api/v1/wifi/export-pdf` | Returns a ReportLab PDF with passwords omitted from the report body. | not specified in code | not specified in code | not specified in code |

## Paths that appear in other guides and are not registered here

The frontend contract and security matrix mention some paths that `server.ts` and the FastAPI routers do not define. Examples include `/api/v1/auth/sessions`, `/api/v1/auth/2fa/setup`, `/api/v1/auth/2fa/confirm`, `/api/v1/windows/agents`, `/api/v1/findings` as a GET, `/api/v1/reports` as a GET, `/api/v1/users`, and `/api/v1/audit-logs`. This reference lists only routes present in the current server and router source.
