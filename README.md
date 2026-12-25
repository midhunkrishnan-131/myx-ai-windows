# MYX AI (Windows Edition)

[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)](https://www.python.org/)

**Discover. Detect. Defend.** Version 2.4.0-WIN, by Midhun Krishnan.

MYX AI is a defensive cybersecurity assessment platform for websites, networks, Wi-Fi and Windows 10/11 hosts. Analysts verify the targets they're allowed to test, run assessments, triage findings mapped to CWE, get help from an AI security analyst, and publish approved reports.

> **Authorized testing only.** Scan only systems you own or have written permission to assess. Every target has to be verified before MYX AI will touch it.

It has three parts:

- **Security console and integrated API**: a React console served by an Express server (`server.ts`), which also runs auth, sessions and the `/api/v1` routes.
- **FastAPI security service** (optional, `backend/`): header scoring, scanner report parsing, the AI copilot and PDF reports.
- **Windows agent** (`windows_agent/`): read-only collectors for host security posture.

---

## What It Assesses

| Area | What MYX AI checks |
| --- | --- |
| **Web application security** | Scores nine HTTP controls out of 100: CSP, HSTS, clickjacking defense, cookie `Secure`/`HttpOnly`/`SameSite` flags, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, server banner disclosure and HTTPS redirection |
| **Network exposure** | TCP checks against a verified host using a built-in risky-port catalog (FTP, Telnet, unencrypted IMAP, WinRM over HTTP and more) plus custom ports |
| **Windows host posture** | Read-only PowerShell collectors for Microsoft Defender status (`Get-MpComputerStatus`), firewall profiles, BitLocker volumes, listening TCP connections and system inventory |
| **Wi-Fi security** | Saved WLAN profiles via `netsh`, flags open networks, deprecated WEP, WPA and TKIP, and WPS exposure, and scores passphrase strength offline |
| **Phishing and malicious URLs** | LinkGuard checks URLs for lexical red flags, punycode and homograph tricks, with optional VirusTotal and Google Safe Browsing lookups |
| **Scanner results** | Imports Burp XML, Nmap XML, Nessus (`.nessus`) and ZAP or Nikto JSON through a `defusedxml` parser with a 25 MB cap |

Findings carry a severity and a CWE ID (for example CWE-319 cleartext transmission, CWE-1021 clickjacking, CWE-614 insecure cookies, CWE-200 information exposure). They move through status, assignment, comments and an audit trail, and reports need admin approval before they're marked ready to publish.

---

## AI Security Analyst

- Explains findings, writes executive summaries and answers questions in the AI Security Analyst and AI Report Studio screens.
- Uses Gemini first, then a second Gemini key, then Groq as failover.
- The FastAPI copilot classifies intent, retrieves context with BM25 and hybrid retrieval, reranks it and keeps conversation memory. Retrieval works without an API key.
- Scanner output and retrieved documents are wrapped as untrusted context before they reach the model, to defend against indirect prompt injection.

---

## Security Built Into the Platform

A security tool has to be safe to run itself. These controls are in the code:

- **Target authorization**: a target is verified by DNS TXT record, HTTP challenge or admin lab approval before any scan.
- **SSRF and DNS rebinding guard**: outbound requests reject loopback, private ranges, cloud metadata addresses and non-HTTP schemes, and pin the resolved IP so DNS can't be swapped mid-request. Private lab targets need lab mode plus admin approval.
- **Authentication**: scrypt password hashing on the integrated server and Argon2id helpers in FastAPI, strong password rules, rate-limited logins and server-side session checks.
- **Sessions and CSRF**: `myx_session` cookie with `HttpOnly` and `SameSite=Lax`, a random per-session CSRF token checked in constant time on every state-changing request.
- **Role-based access**: `ADMIN`, `SECURITY_ANALYST` and `VIEWER`. Self-registration can't create an admin, and the first admin gets a one-time generated password unless you set one.
- **Secrets handling**: API keys stay server side. `ENCRYPTION_MASTER_KEY` is required and validated as a Fernet key at startup. Wi-Fi keys are read locally on demand and never saved, and Wi-Fi PDFs redact passwords.
- **Read-only agent**: the Windows collectors only read. There's no remote shell.

Audits and checklists for these controls are listed under [Documentation](#documentation).

---

## Still Preview Data

These screens show sample data or are only partly wired up:

- **SSL/TLS Analyzer** shows the bundled sample with your hostname and port swapped in. It doesn't open a TLS connection.
- **DNS Analyzer** parses SPF and DMARC you paste. The rest, including DNSSEC, is sample data.
- **Account Security** 2FA: the setup and confirm routes aren't implemented on the integrated server, and `verify-2fa` only checks code length. TOTP helpers exist in `backend/app/auth/totp.py` but aren't mounted on a route.
- **Scanner import** on the integrated server stores a record without parsing. The real parser (Burp, Nmap, Nessus, ZAP and Nikto, 25 MB cap) is `backend/app/security/file_validator.py`.
- **Integrations** keep provider secrets in memory only. Resend and URLhaus keys are accepted but nothing calls them.
- **Windows agent `enroll`** prints the server URL and exits without sending the token.

---

## Tech Stack

| Layer | Tools |
| --- | --- |
| UI | React 19, TypeScript, Vite 8, Tailwind CSS 4, React Router 7, Recharts, Lucide, Motion |
| Integrated server | Node.js, Express 4 |
| API service | Python, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2 |
| Database | SQLite by default, PostgreSQL through `DATABASE_URL` |
| AI | `@google/genai` (Node), `google-genai` (FastAPI), Groq failover |
| Documents | ReportLab, `python-docx` |
| Tests | `node:test` via `tsx`, pytest |

---

## Quick Start

### Prerequisites

- Node.js 22.13+ (20.19 also works) and npm 10
- Python 3.11+ for FastAPI and the Windows agent
- Windows 10 or 11 to run the agent collectors

PostgreSQL and every AI or threat-intel key are optional.

### 1. Install

```bash
npm ci

cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

For the agent, run the same venv steps in `windows_agent/` on a Windows host. `pywin32` and `wmi` install on Windows only.

### 2. Configure

```bash
cp .env.example .env
cp backend/.env.example backend/.env
```

Fill in your own values. Both `.env` files are gitignored, so never commit them.

### 3. Run

```bash
npm run dev                          # console + integrated API on http://127.0.0.1:3000
```

Open http://127.0.0.1:3000/login and create an analyst or viewer at `/register`. Passwords need 10+ characters with upper, lower, digit and symbol.

If you don't set an admin password, the server prints a one-time admin password once at startup.

Optional FastAPI service, from `backend/` with the venv active:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Then pick **External FastAPI Server** in Settings. API docs are at http://127.0.0.1:8000/api/docs. The schema is created on startup with `create_all`. `alembic upgrade head` won't work yet because `backend/migrations` isn't in the repo.

Production build:

```bash
npm run build
NODE_ENV=production npm start        # PowerShell: $env:NODE_ENV="production"; npm start
```

Use `npm start`, not `npm run preview`, because preview serves only static files and has no API.

Windows agent, from `windows_agent/`:

```powershell
python myx_windows_agent.py audit
```

Health check: `curl -s http://127.0.0.1:3000/api/v1/health`

---

## Environment Variables

The integrated server reads the root `.env`, then fills gaps from `backend/.env`. Vite reads `VITE_*` from the root. FastAPI reads `backend/.env` when started from `backend/`.

**Integrated server and UI**

| Name | Purpose |
| --- | --- |
| `FRONTEND_PORT` | Listen port (default 3000) |
| `NODE_ENV` | `production` serves `dist/`, otherwise Vite middleware |
| `TRUST_PROXY`, `COOKIE_SECURE` | Reverse proxy and Secure cookie settings |
| `CORS_ALLOWED_ORIGINS` | Comma-separated allowed origins |
| `ADMIN_BOOTSTRAP_EMAIL`, `ADMIN_BOOTSTRAP_PASSWORD` | First admin account |
| `ADMIN_INITIAL_PASSWORD` | Alternate bootstrap password, also read by FastAPI |
| `GEMINI_API_KEY`, `GEMINI_API_KEY_2`, `GROQ_API_KEY` | AI providers, in failover order |
| `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY` | Optional LinkGuard lookups |
| `VITE_API_BASE_URL`, `VITE_APP_ENV` | UI API origin (blank = same origin) and env label |
| `DISABLE_HMR` | Turn off Vite HMR |

**FastAPI**

| Name | Purpose |
| --- | --- |
| `APP_ENV`, `HOST`, `PORT` | Environment label and bind settings |
| `DATABASE_URL` | Database URL. Unset uses SQLite under `backend/runtime/` |
| `ENCRYPTION_MASTER_KEY` | Required Fernet key for secrets at rest. FastAPI won't start without it (see `backend/.env.example`) |
| `SESSION_COOKIE_NAME`, `SESSION_COOKIE_SECURE`, `SESSION_TTL_HOURS` | Session cookie settings |
| `CSRF_SECRET_KEY` | CSRF secret |
| `GEMINI_PRIMARY_MODEL`, `GEMINI_ADVANCED_MODEL`, `GEMINI_FAST_MODEL`, `GEMINI_EMBEDDING_MODEL` | Model names |
| `ALLOW_CONTROLLED_LAB_TARGETS` | Lab-target policy |
| `OUTBOUND_HTTP_TIMEOUT_SECONDS`, `OUTBOUND_HTTP_MAX_REDIRECTS`, `OUTBOUND_HTTP_MAX_BYTES` | Outbound request limits |
| `MAX_SCANNER_UPLOAD_MB` | Scanner upload cap |
| `RESEND_API_KEY`, `RESEND_FROM_EMAIL`, `URLHAUS_AUTH_KEY` | Accepted but not used yet |

Accounts, sessions and the SQLite file live in `backend/runtime/`, which is gitignored.

---

## Tests

```bash
npm run lint                                                        # type check
npx tsx --test src/utils/securityLogic.test.ts src/utils/securityMaster.test.ts
cd backend && pytest
```

---

## Project Structure

```text
.
├── server.ts                Express API, sessions, Vite or dist/
├── src/                     React console
│   ├── pages/               Auth portal and console screens
│   ├── components/          Shell, navigation, shared UI
│   ├── services/            API client and domain calls
│   ├── context/, hooks/     Auth and system status
│   ├── utils/               securityLogic.ts and tests
│   ├── config/, types/      Brand, env, shared types
│   └── data/                Preview records for unwired routes
├── public/                  Brand mark and a static project write-up
├── backend/
│   ├── app/
│   │   ├── main.py          FastAPI entry
│   │   ├── routers/         Assessments, AI copilot, Wi-Fi lab
│   │   ├── services/        Scoring, retrieval, PDFs, Wi-Fi
│   │   ├── models/          SQLAlchemy tables
│   │   ├── auth/            Password hashing and TOTP helpers
│   │   ├── security/        SSRF guard, scanner upload parser
│   │   └── database/        Engine and create_all seed
│   ├── tests/
│   └── .env.example
├── windows_agent/           Windows 10/11 collectors (see README_AGENT.md)
└── docs/API_REFERENCE.md    v1 endpoint reference
```

---

## Documentation

- **Architecture**: [ARCHITECTURE.md](ARCHITECTURE.md), [AUTHENTICATION_ARCHITECTURE.md](AUTHENTICATION_ARCHITECTURE.md), [SESSION_STORAGE_ARCHITECTURE.md](SESSION_STORAGE_ARCHITECTURE.md), [API_INTEGRATION.md](API_INTEGRATION.md), [docs/API_REFERENCE.md](docs/API_REFERENCE.md)
- **Security**: [API_SECURITY_MATRIX.md](API_SECURITY_MATRIX.md), [SECURITY_AUDIT.md](SECURITY_AUDIT.md), [SECURITY_REMEDIATION.md](SECURITY_REMEDIATION.md), [CREDENTIAL_ROTATION_GUIDE.md](CREDENTIAL_ROTATION_GUIDE.md), [GIT_HISTORY_CLEANUP.md](GIT_HISTORY_CLEANUP.md), [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md), [FINAL_SECURITY_VERIFICATION.md](FINAL_SECURITY_VERIFICATION.md)
- **Deployment**: [DEPLOYMENT_SECURITY_CHECKLIST.md](DEPLOYMENT_SECURITY_CHECKLIST.md), [PRODUCTION_HTTPS_CONFIGURATION.md](PRODUCTION_HTTPS_CONFIGURATION.md), [PRODUCTION_DEPLOYMENT_CHECKLIST.md](PRODUCTION_DEPLOYMENT_CHECKLIST.md)
- **Status and handoff**: [PROJECT_STATUS.md](PROJECT_STATUS.md), [ANTIGRAVITY_HANDOFF.md](ANTIGRAVITY_HANDOFF.md), [windows_agent/README_AGENT.md](windows_agent/README_AGENT.md)

---

## Contributing

- Branch from `main` and describe the behavior you changed.
- Don't commit `.env` files, `backend/runtime/`, databases or startup one-time passwords.
- Run the lint and test commands above before opening a PR.
- Agent changes need a Windows 10 or 11 host to test.

There's no license file yet, so ask before redistributing.
