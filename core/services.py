"""Public service functions for the core app.

Other apps must import from here, never from core.models directly.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from core.models import AuditLog, Target, User


def log_action(
    user: "User | None",
    action: str,
    target: "Target | None" = None,
    details: dict[str, Any] | None = None,
) -> "AuditLog":
    """Create and return an AuditLog entry.

    Args:
        user: The user performing the action, or None for system actions.
        action: Short description of what happened.
        target: The Target the action relates to, if any.
        details: Arbitrary JSON-serialisable metadata.

    Returns:
        The saved AuditLog instance.
    """
    from core.models import AuditLog  # local import to avoid circular imports

    return AuditLog.objects.create(
        user=user,
        action=action,
        target=target,
        details=details or {},
    )
