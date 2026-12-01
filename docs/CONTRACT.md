# docs/CONTRACT.md — Finding Format and Scanner Service Contract

> **This contract must not change without explicit agreement from all contributors.**
> It is the shared language between the scanner engine, the dashboard, and any CI
> integration. Breaking changes here break everything downstream.

---

## Finding Format

Every finding produced by any scan tool, or by our own checks, must be normalised into
this structure before it is stored or returned by any service function.

```json
{
  "id": "uuid",
  "scan_id": "uuid",
  "tools": ["zap", "semgrep"],
  "title": "SQL Injection",
  "description": "plain-language explanation",
  "severity": "critical|high|medium|low|info",
  "confidence": "high|medium|low",
  "owasp_category": "A03:2021-Injection",
  "cwe": "CWE-89",
  "location": {
    "type": "url|file",
    "value": "/rest/products/search",
    "line": null,
    "parameter": "q"
  },
  "evidence": "snippet",
  "fingerprint": "sha256 for dedup and comparison",
  "risk_score": 0,
  "fix": {
    "summary": "",
    "vulnerable_example": "",
    "fixed_example": ""
  },
  "status": "open|fixed|ignored",
  "first_seen": "iso datetime",
  "last_seen": "iso datetime"
}
```

### Field notes

| Field | Meaning |
|---|---|
| `fingerprint` | SHA-256 hash of `(title, location.type, location.value, location.line, cwe)`. Used for deduplication across scans and for change detection in `compare_scans`. |
| `risk_score` | Computed integer (0–100) by the value-add layer. Never set by raw tool output. |
| `tools` | List of tool names that reported this finding. Populated at dedup time when multiple tools agree. |
| `status` | Set to `open` on first insert; updated to `fixed` or `ignored` by the user or CI gate. |

---

## Scanner Service Functions (`scanner/services.py`)

These are the **only** functions the dashboard and CI gate may call. No other import
from `scanner` is permitted.

```python
def start_scan(
    target: Target,
    scan_types: list[str],
    requested_by: User,
) -> Scan:
    """Validate target ownership and verification, enqueue the Celery task,
    write an AuditLog entry, and return the new Scan object."""

def get_scan(scan_id: uuid.UUID) -> Scan:
    """Return the Scan for the given id, raising ObjectDoesNotExist if missing."""

def get_findings(
    scan_id: uuid.UUID,
    filters: dict | None = None,
) -> QuerySet:
    """Return findings for a scan, optionally filtered by severity, status, or tool."""

def compare_scans(
    old_scan_id: uuid.UUID,
    new_scan_id: uuid.UUID,
) -> dict:
    """
    Compare two scans by fingerprint.

    Returns:
        {
            "new":       [...],   # fingerprints present in new, absent in old
            "fixed":     [...],   # fingerprints present in old, absent in new
            "unchanged": [...],   # fingerprints in both, severity unchanged
            "worsened":  [...],   # fingerprints in both, severity increased in new
        }
    """

def get_severity_summary(scan_id: uuid.UUID) -> dict:
    """
    Return a count of findings grouped by severity.

    Returns:
        {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    """
```
