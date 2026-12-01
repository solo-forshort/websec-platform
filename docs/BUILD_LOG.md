# BUILD_LOG.md

---

## Stage 0 — Project foundation

**Date:** 2026-12-01

### What was built

- `AGENTS.md` — project rules, stack, layout, and conventions.
- `docs/CONTRACT.md` — the canonical finding format and scanner service API; must
  not change without agreement.
- `requirements.txt`, `.gitignore`, `.env.example` — project scaffolding.
- Django project `secplatform/` with settings that read secrets from `.env`.
- Three Django apps: `core/`, `scanner/`, `dashboard/`.
- `core` custom `User` model (extends `AbstractUser`) with a `role` field
  (admin / developer / viewer, default developer).
- `core.Target` model — name, URL, owner, `is_verified`, `verification_token`
  (auto-generated on first save), `created_at`.
- `core.AuditLog` model — user, action, target, details (JSON), created_at.
- `core/services.py` — `log_action(user, action, target, details)`.
- `scanner/services.py` — stub service functions matching `docs/CONTRACT.md`.
- Django admin registrations for User, Target, AuditLog with sensible list displays.
- `docker-compose.yml` — Redis 7 and OWASP Juice Shop with resource limits.
- `README.md` — setup, run, test instructions.
- `pytest.ini` configuration.
- 10 passing tests covering: default user role, Target token auto-generation
  (creation, uniqueness, stability on re-save), and `log_action` (creates record,
  stores details, works without user, links target).

### Why it is needed for the brief

The brief requires a platform where developers register apps and run scans. Every
subsequent feature — scan engine, value-add layer, CI gate — depends on verified
ownership (Target), identity and permissions (User / role), and an immutable record of
all actions (AuditLog). The contract document locks the finding format so all parts of
the system can be built independently. The Docker Compose file gives developers a
working Redis broker and a safe scan target from day one.

### How to run it

```bash
cp .env.example .env        # then set SECRET_KEY
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver  # → http://127.0.0.1:8000/admin/

pytest -v                   # run all tests

docker compose up -d        # start Redis + Juice Shop
```

### Explain it like I'm 5

We set up the skeleton of the project — like building the frame of a house before the
walls go up. We made a place for users to log in, a way to record which websites
belong to whom, and a diary that writes down everything that happens. We also wrote a
"contract" that says exactly what a security finding looks like, so every part of the
project speaks the same language. And we started a little recipe book of rules so
everyone building the house knows how to do it the same way.
