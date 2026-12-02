"""Django signal handlers for authentication events.

Writes AuditLog entries for login, logout, and failed login attempts.
The attempted username is recorded on failure; passwords are never stored.
"""

from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)
from django.dispatch import receiver


@receiver(user_logged_in)
def on_login(sender, request, user, **kwargs) -> None:  # type: ignore[no-untyped-def]
    """Write an audit entry when a user successfully logs in."""
    from core.services import log_action

    log_action(user=user, action="user_login", details={"ip": _get_ip(request)})


@receiver(user_logged_out)
def on_logout(sender, request, user, **kwargs) -> None:  # type: ignore[no-untyped-def]
    """Write an audit entry when a user logs out."""
    from core.services import log_action

    log_action(user=user, action="user_logout", details={"ip": _get_ip(request)})


@receiver(user_login_failed)
def on_login_failed(sender, credentials, request, **kwargs) -> None:  # type: ignore[no-untyped-def]
    """Write an audit entry when a login attempt fails.

    Records the attempted username only. The password is explicitly excluded.
    """
    from core.services import log_action

    log_action(
        user=None,
        action="user_login_failed",
        details={
            "attempted_username": credentials.get("username", ""),
            "ip": _get_ip(request),
        },
    )


def _get_ip(request) -> str:  # type: ignore[no-untyped-def]
    """Extract the client IP from a request, respecting X-Forwarded-For."""
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "")
