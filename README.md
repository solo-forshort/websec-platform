# Integrated Web Application Security Platform

A university project (ATU, due 20 Dec 2026) that lets developers register web
applications they own, run security scans with integrated tools (OWASP ZAP, Semgrep,
Trivy, and custom header / TLS / cookie checks), and receive unified, deduplicated,
risk-scored findings with plain-language fix guidance, scan comparison, downloadable
reports, and a CI gate.

---

## Prerequisites

| Tool | Version |
|---|---|
| Python | 3.11+ |
| Docker + Docker Compose | any recent version |
| Git | any |

---

## Setup

```bash
# 1. Clone the repository
git clone <repo-url>
cd websec-platform

# 2. Create and activate a virtual environment
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Create your .env file
cp .env.example .env
# Edit .env and set a real SECRET_KEY

# 5. Apply migrations
python manage.py migrate

# 6. Create a superuser (for /admin/)
python manage.py createsuperuser
```

---

## Running the development server

```bash
python manage.py runserver
```

Then open <http://127.0.0.1:8000/admin/>.

---

## Running the background services (Redis + Juice Shop)

```bash
docker compose up -d
```

Redis runs on port 6379. Juice Shop (the scan target used in development) runs on
port 3000.

---

## Running the tests

```bash
pytest
```

To see verbose output:

```bash
pytest -v
```

---

## Project layout

```
secplatform/   Django project (settings, urls, wsgi, asgi)
core/          Accounts, roles, targets, audit log
scanner/       Scan engine and value-add layer
dashboard/     UI, reports, CI gate API
docs/          Design notes, build log, contract
```

See `AGENTS.md` for the full architecture rules and conventions, and
`docs/CONTRACT.md` for the canonical finding format.
