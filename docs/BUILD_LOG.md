# BUILD_LOG.md

---

## Stage 1 — Authentication, authorisation, and target management

**Date:** 2026-12-01

### What was built

- **Sign-up / login / logout** using Django's built-in auth views and password validators.
  Sign-up always creates role `developer`; `admin` and `viewer` roles are granted only
  through the Django admin.
- **Auth signals** (`core/signals.py`): AuditLog entries for login, logout, and failed
  login (stores attempted username, never the password).
- **Secure cookie settings**: `SESSION_COOKIE_HTTPONLY`, `CSRF_COOKIE_HTTPONLY`,
  `SESSION_COOKIE_SAMESITE='Lax'`; `*_SECURE` and HSTS flags gated on `PRODUCTION` env var.
- **`TargetAccess` model**: explicit viewer/manager grants between users, enforcing that
  a `viewer`-role user can never receive `manager` access.
- **`core/permissions.py`**: `can_view`, `can_manage`, `targets_visible_to` — admins
  see everything, owners are always managers, grants are checked for everyone else.
  Hidden targets return 404 so their existence is not leaked.
- **`core/services.py`** extended with: `register_target`, `verify_target` (with SSRF
  protection — hostname resolved once, private/reserved IPs blocked unless
  `ALLOW_LOCAL_TARGETS=true`, redirects disabled, 1 KB cap, constant-time token
  comparison), `share_target`, `revoke_access`, `assert_can_scan`.
- **URL change resets `is_verified`** in `Target.save()`.
- **`scanner/services.start_scan`** now calls `assert_can_scan` first.
- **Django admin**: `TargetAccess` registered; "Mark selected targets as verified"
  action added to `TargetAdmin` with audit logging.
- **Views and templates**: target list, create, detail (with token/well-known
  instructions and sharing UI), edit, delete (confirmation), verify-now POST endpoint.
  All state-changing views use POST + CSRF. Unauthenticated users are redirected to
  login. Hidden targets return 404.
- **`core/forms.py`**: `SignUpForm`, `TargetCreateForm`, `TargetEditForm`, `ShareTargetForm`.
- **`core/urls.py`** and `secplatform/urls.py` wired together; root redirects to `/targets/`.
- **`templates/base.html`**: semantic HTML base with nav, messages, minimal inline styles.
- **36 new tests** in `core/tests/test_stage1.py` covering all permission rules, 404
  for hidden targets, `assert_can_scan` cases, verification success/failure/network
  error/audit, all four SSRF block cases, redirect-not-followed, URL-change reset,
  failed login audit, and revoke_access.

### Why it is needed for the brief

The brief requires that only verified owners can run scans, that sharing and role
separation are enforced, and that every action is audited. This stage delivers all
three: the access model gates every downstream feature, the SSRF-safe verification
proves ownership without being exploitable, and the audit signals give the platform a
tamper-evident record from the first user action.

### How to run it

```bash
pip install -r requirements.txt
python manage.py makemigrations
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver   # → http://127.0.0.1:8000/

pytest -v
```

Add `ALLOW_LOCAL_TARGETS=true` to `.env` to verify targets running on localhost
(e.g. the Juice Shop container at `http://localhost:3000`).

Use the Django admin → Targets → "Mark selected targets as verified" to verify a target
without hosting the token file, for demo purposes.

### Explain it like I'm 5

Imagine the platform is a building with locked rooms. This stage puts a security desk
at the front door (login), hands out ID badges saying whether you are a developer,
admin, or viewer, and writes down in a diary every time someone walks in, out, or
tries the wrong door code. It also adds a "prove you own this website" step — like
leaving a note in a specific spot on your website so we can check it's really yours
before letting anyone scan it. We also made sure nobody can trick the platform into
checking notes hidden inside our own building instead of out on the internet.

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
