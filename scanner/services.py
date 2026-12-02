"""Public service functions for the scanner app.

Stub implementations — full logic added in later stages.
Other apps must import from here only.
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from core.models import Target, User


def start_scan(
    target: "Target",
    scan_types: list[str],
    requested_by: "User",
) -> Any:
    """Validate target ownership and verification, enqueue the Celery task,
    write an AuditLog entry, and return the new Scan object.

    Stage 1: assert_can_scan is called here; full implementation in Stage 2.
    """
    from core.services import assert_can_scan  # service-layer boundary

    assert_can_scan(requested_by, target)
    raise NotImplementedError("start_scan enqueue logic will be implemented in Stage 2.")


def get_scan(scan_id: uuid.UUID) -> Any:
    """Return the Scan for the given id, raising ObjectDoesNotExist if missing.

    Not yet implemented — raises NotImplementedError until Stage 2.
    """
    raise NotImplementedError("get_scan will be implemented in Stage 2.")


def get_findings(
    scan_id: uuid.UUID,
    filters: dict | None = None,
) -> "QuerySet":
    """Return findings for a scan, optionally filtered by severity, status, or tool.

    Not yet implemented — raises NotImplementedError until Stage 2.
    """
    raise NotImplementedError("get_findings will be implemented in Stage 2.")


def compare_scans(
    old_scan_id: uuid.UUID,
    new_scan_id: uuid.UUID,
) -> dict:
    """Compare two scans by fingerprint.

    Returns a dict with keys: new, fixed, unchanged, worsened.
    Not yet implemented — raises NotImplementedError until Stage 2.
    """
    raise NotImplementedError("compare_scans will be implemented in Stage 2.")


def get_severity_summary(scan_id: uuid.UUID) -> dict:
    """Return a count of findings grouped by severity.

    Returns: {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    Not yet implemented — raises NotImplementedError until Stage 2.
    """
    raise NotImplementedError("get_severity_summary will be implemented in Stage 2.")
