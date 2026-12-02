"""Permission helpers for the core app.

Rules:
- An admin user can view and manage every target.
- A target's owner is always a manager.
- A TargetAccess grant of level 'manager' confers management rights.
- A TargetAccess grant of level 'viewer' confers view-only rights.
- Everyone else gets no access; hidden targets return 404.
- A user with role 'viewer' can never be granted 'manager' access.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from django.db.models import QuerySet

if TYPE_CHECKING:
    from core.models import Target, User


def can_view(user: "User", target: "Target") -> bool:
    """Return True if *user* may view *target* and its results."""
    if not user.is_authenticated:
        return False
    if user.role == "admin":
        return True
    if target.owner_id == user.pk:
        return True
    from core.models import TargetAccess
    return TargetAccess.objects.filter(target=target, user=user).exists()


def can_manage(user: "User", target: "Target") -> bool:
    """Return True if *user* may edit, verify, share, and scan *target*."""
    if not user.is_authenticated:
        return False
    if user.role == "admin":
        return True
    if target.owner_id == user.pk:
        return True
    from core.models import TargetAccess
    return TargetAccess.objects.filter(
        target=target, user=user, level=TargetAccess.Level.MANAGER
    ).exists()


def targets_visible_to(user: "User") -> "QuerySet":
    """Return a queryset of all Target objects the user is allowed to see."""
    from core.models import Target, TargetAccess

    if not user.is_authenticated:
        return Target.objects.none()
    if user.role == "admin":
        return Target.objects.all()

    # Targets the user owns, plus targets they have an explicit grant for.
    owned = Target.objects.filter(owner=user)
    granted_ids = TargetAccess.objects.filter(user=user).values_list("target_id", flat=True)
    granted = Target.objects.filter(pk__in=granted_ids)
    return (owned | granted).distinct()
