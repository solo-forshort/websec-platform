"""Public service functions for the core app.

Other apps must import from here, never from core.models directly.
"""

from __future__ import annotations

import hmac
import ipaddress
import socket
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError

if TYPE_CHECKING:
    from core.models import AuditLog, Target, TargetAccess, User


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _is_private_address(ip_str: str) -> bool:
    """Return True if the IP address is loopback, private, link-local or reserved."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable → treat as unsafe
    return (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _ssrf_safe_resolve(hostname: str) -> str:
    """Resolve *hostname* to an IP and validate it against SSRF rules.

    Returns the resolved IP string.
    Raises ValidationError if the address is disallowed.
    """
    allow_local = getattr(settings, "ALLOW_LOCAL_TARGETS", False)
    try:
        ip = socket.gethostbyname(hostname)
    except socket.gaierror as exc:
        raise ValidationError(f"Cannot resolve hostname '{hostname}': {exc}") from exc

    if not allow_local and _is_private_address(ip):
        raise ValidationError(
            f"Target hostname '{hostname}' resolves to a private/reserved address "
            f"({ip}) which is not permitted."
        )
    return ip


# ---------------------------------------------------------------------------
# Audit helper
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Target management
# ---------------------------------------------------------------------------

def register_target(user: "User", name: str, url: str) -> "Target":
    """Create and return a new Target owned by *user*.

    Writes an audit log entry. The target is unverified on creation.

    Args:
        user: The owner of the new target.
        name: Display name.
        url: The target's base URL.

    Returns:
        The saved Target instance.
    """
    from core.models import Target

    target = Target.objects.create(name=name, url=url, owner=user)
    log_action(user=user, action="target_created", target=target, details={"url": url})
    return target


def verify_target(user: "User", target: "Target") -> bool:
    """Attempt to verify ownership of *target* via its well-known URL.

    Fetches ``<target.url>/.well-known/websec-verify.txt`` and compares
    the response body (up to 1 KB) against the stored verification token
    using a constant-time comparison to prevent timing attacks.

    SSRF protection: the hostname is resolved once, validated against
    private/reserved ranges (unless ALLOW_LOCAL_TARGETS is true), and the
    HTTP request is sent to the resolved IP directly so a DNS rebind between
    the check and the request cannot redirect it to a different host.

    Args:
        user: The user requesting verification.
        target: The Target to verify.

    Returns:
        True if verification succeeded, False otherwise.

    Raises:
        ValidationError: If the target URL is invalid or the hostname
            resolves to a disallowed address.
    """
    import requests  # imported here so the module loads without requests installed in tests

    parsed = urlparse(target.url)
    if parsed.scheme not in ("http", "https"):
        raise ValidationError("Target URL must use http or https.")

    hostname = parsed.hostname
    if not hostname:
        raise ValidationError("Target URL has no hostname.")

    # Resolve and validate the IP once.
    ip = _ssrf_safe_resolve(hostname)

    # Build the well-known URL, substituting the resolved IP for the hostname
    # so the HTTP request goes to the same address we validated.
    port = parsed.port
    netloc = f"{ip}:{port}" if port else ip
    verify_url = f"{parsed.scheme}://{netloc}/.well-known/websec-verify.txt"

    try:
        response = requests.get(
            verify_url,
            timeout=5,
            allow_redirects=False,
            headers={"Host": hostname},  # keep the Host header correct for vhosts
            stream=True,
        )
        content = response.raw.read(1024).decode("utf-8", errors="replace").strip()
    except requests.RequestException as exc:
        log_action(
            user=user,
            action="target_verification_failed",
            target=target,
            details={"reason": str(exc)},
        )
        return False

    token_matches = hmac.compare_digest(content, target.verification_token)

    if token_matches:
        target.is_verified = True
        target.save(update_fields=["is_verified"])
        log_action(user=user, action="target_verified", target=target)
    else:
        log_action(
            user=user,
            action="target_verification_failed",
            target=target,
            details={"reason": "token_mismatch"},
        )

    return token_matches


# ---------------------------------------------------------------------------
# Access management
# ---------------------------------------------------------------------------

def share_target(
    user: "User",
    target: "Target",
    grantee: "User",
    level: str,
) -> "TargetAccess":
    """Grant *grantee* access to *target* at the specified *level*.

    Rules:
    - Only a manager (or admin) of the target may share it.
    - A user with role 'viewer' cannot be granted 'manager' access.
    - You cannot share a target with its owner (they are always a manager).

    Args:
        user: The user performing the share action.
        target: The target to share.
        grantee: The user to grant access to.
        level: 'viewer' or 'manager'.

    Returns:
        The created or updated TargetAccess instance.

    Raises:
        PermissionDenied: If *user* cannot manage the target.
        ValidationError: If the grant would violate a business rule.
    """
    from core.models import TargetAccess
    from core.permissions import can_manage

    if not can_manage(user, target):
        raise PermissionDenied("You do not have permission to share this target.")

    if level not in (TargetAccess.Level.VIEWER, TargetAccess.Level.MANAGER):
        raise ValidationError(f"Invalid access level: {level!r}")

    if grantee.pk == target.owner_id:
        raise ValidationError("Cannot grant access to the target owner; they are already a manager.")

    if level == TargetAccess.Level.MANAGER and grantee.role == "viewer":
        raise ValidationError(
            f"User '{grantee.username}' has role 'viewer' and cannot be granted manager access."
        )

    access, created = TargetAccess.objects.update_or_create(
        target=target,
        user=grantee,
        defaults={"level": level, "granted_by": user},
    )

    log_action(
        user=user,
        action="target_shared",
        target=target,
        details={
            "grantee": grantee.username,
            "level": level,
            "created": created,
        },
    )
    return access


def revoke_access(user: "User", target: "Target", grantee: "User") -> None:
    """Revoke *grantee*'s explicit access to *target*.

    Args:
        user: The user performing the revocation.
        target: The target whose access grant is being removed.
        grantee: The user whose access is being revoked.

    Raises:
        PermissionDenied: If *user* cannot manage the target.
        ValidationError: If no grant exists for *grantee*.
    """
    from core.models import TargetAccess
    from core.permissions import can_manage

    if not can_manage(user, target):
        raise PermissionDenied("You do not have permission to revoke access to this target.")

    deleted_count, _ = TargetAccess.objects.filter(target=target, user=grantee).delete()
    if deleted_count == 0:
        raise ValidationError(
            f"No access grant exists for '{grantee.username}' on this target."
        )

    log_action(
        user=user,
        action="target_access_revoked",
        target=target,
        details={"grantee": grantee.username},
    )


# ---------------------------------------------------------------------------
# Scan gate
# ---------------------------------------------------------------------------

def assert_can_scan(user: "User", target: "Target") -> None:
    """Raise PermissionDenied unless *user* can manage *target* and it is verified.

    Called by scanner.services.start_scan before any scan work begins.

    Args:
        user: The user requesting the scan.
        target: The target to be scanned.

    Raises:
        PermissionDenied: If the user lacks manager access or the target is unverified.
    """
    from core.permissions import can_manage

    if not can_manage(user, target):
        raise PermissionDenied("You do not have permission to scan this target.")
    if not target.is_verified:
        raise PermissionDenied(
            "Target must be verified before scanning. "
            "Publish the verification token at the well-known URL and use "
            "'Verify now' to confirm ownership."
        )
