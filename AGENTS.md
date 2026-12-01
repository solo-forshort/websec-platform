# AGENTS.md — Integrated Web Application Security Platform

## What This Project Is

A web platform where developers register web applications they own, run security scans
using integrated tools (OWASP ZAP, Semgrep, Trivy, plus our own header / TLS / cookie
checks), and receive unified, deduplicated, risk-scored findings with plain-language fix
guidance, scan comparison, downloadable reports, and a CI gate.

Integrating the external tools alone does not meet the brief. The value-add layer —
deduplication, risk scoring, plain-language explanations, comparison across scans, and
the CI gate — is the point of the project.

---

## Stack

| Layer | Technology |
|---|---|
| Language | Python 3.11+ |
| Web framework | Django + Django REST Framework |
| Task queue | Celery + Redis |
| Database (dev) | SQLite (PostgreSQL in production) |
| Front end | Django templates · HTMX · Alpine.js · Tailwind CSS · Chart.js |
| Containers | Docker / Docker Compose |

No React. No other front-end framework.

---

## Repository Layout

```
secplatform/        Django project (settings, urls, wsgi, asgi)
core/               Accounts, roles, targets, audit log
scanner/            Scan engine and value-add layer (dedup, scoring, fixes, comparison)
dashboard/          UI, reports, CI gate API
docs/               Design notes, build log, contract
```

---

## Rules

1. **Verified targets only.** Every scan requires a `Target` with `is_verified=True`.
2. **Own targets only.** Users may only scan targets they own.
3. **Audit everything.** Every scan action writes an `AuditLog` entry via `log_action`.
4. **Resource limits.** All containers that run scan tools must have CPU/memory limits
   and execution timeouts.
5. **No code execution.** Never execute user-supplied code or payloads.
6. **Detection only.** No exploitation features.

---

## Conventions

- **Type hints** on all function signatures; **short docstrings** on all public functions
  and classes.
- **Tests for every feature** using pytest-django. No feature ships without a test.
- **Small commits with clear messages** following the form `type(scope): summary`.
- **Secrets in `.env` only** — never committed. Use `.env.example` for documentation.
- **Service-layer boundary.** The apps may only call each other through the public
  service functions in `scanner/services.py` and `core/services.py`. Direct imports of
  another app's models from outside that app are not allowed.
- **Build log.** After each development stage, append an entry to `docs/BUILD_LOG.md`
  covering: what was built, why it is needed for the brief, how to run it, and a
  plain-language "explain it like I'm 5" summary.
