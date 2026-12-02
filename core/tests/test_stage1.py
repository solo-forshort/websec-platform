"""Stage 1 tests: auth, permissions, verification, SSRF, audit signals."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied, ValidationError
from django.test import Client

User = get_user_model()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def admin_user(db):
    return User.objects.create_user(username="admin1", password="pass1234!", role="admin")


@pytest.fixture
def developer(db):
    return User.objects.create_user(username="dev1", password="pass1234!", role="developer")


@pytest.fixture
def viewer_user(db):
    return User.objects.create_user(username="viewer1", password="pass1234!", role="viewer")


@pytest.fixture
def other_dev(db):
    return User.objects.create_user(username="dev2", password="pass1234!", role="developer")


@pytest.fixture
def target(db, developer):
    from core.models import Target
    return Target.objects.create(name="Test App", url="https://example.com", owner=developer)


@pytest.fixture
def verified_target(db, developer):
    from core.models import Target
    t = Target.objects.create(name="Verified App", url="https://example.com", owner=developer)
    t.is_verified = True
    t.save(update_fields=["is_verified"])
    return t


# ---------------------------------------------------------------------------
# 1. Sign-up always creates a developer
# ---------------------------------------------------------------------------

@pytest.mark.django_db
class TestSignUp:
    def test_signup_creates_developer(self, client: Client) -> None:
        """POST to /accounts/signup/ creates a user with role 'developer'."""
        response = client.post("/accounts/signup/", {
            "username": "newuser",
            "password1": "Str0ngPass!99",
            "password2": "Str0ngPass!99",
        })
        assert response.status_code in (200, 302)
        user = User.objects.get(username="newuser")
        assert user.role == "developer"

    def test_signup_cannot_set_admin_role(self, client: Client) -> None:
        """Even if 'role' is injected into the POST, sign-up always produces developer."""
        client.post("/accounts/signup/", {
            "username": "hacker",
            "password1": "Str0ngPass!99",
            "password2": "Str0ngPass!99",
            "role": "admin",  # injected — must be ignored
        })
        user = User.objects.filter(username="hacker").first()
        if user:
            assert user.role == "developer"


# ---------------------------------------------------------------------------
# 2. TargetAccess — viewer-role user cannot get manager access
# ---------------------------------------------------------------------------

@pytest.mark.django_db
class TestShareTarget:
    def test_viewer_role_cannot_get_manager_access(
        self, developer, viewer_user, target
    ) -> None:
        """share_target raises ValidationError when granting manager to a viewer-role user."""
        from core.services import share_target

        with pytest.raises(ValidationError, match="viewer"):
            share_target(developer, target, viewer_user, "manager")

    def test_viewer_role_can_get_viewer_access(
        self, developer, viewer_user, target
    ) -> None:
        """A viewer-role user can be granted viewer-level access."""
        from core.services import share_target

        access = share_target(developer, target, viewer_user, "viewer")
        assert access.level == "viewer"

    def test_non_manager_cannot_share(self, other_dev, viewer_user, target) -> None:
        """A user without manager access cannot share the target."""
        from core.services import share_target

        with pytest.raises(PermissionDenied):
            share_target(other_dev, target, viewer_user, "viewer")

    def test_cannot_share_with_owner(self, developer, target) -> None:
        """Sharing a target with its own owner raises ValidationError."""
        from core.services import share_target

        with pytest.raises(ValidationError, match="owner"):
            share_target(developer, target, developer, "viewer")


# ---------------------------------------------------------------------------
# 3. Permission rules
# ---------------------------------------------------------------------------

@pytest.mark.django_db
class TestPermissions:
    def test_admin_can_view_all(self, admin_user, target) -> None:
        from core.permissions import can_view
        assert can_view(admin_user, target) is True

    def test_admin_can_manage_all(self, admin_user, target) -> None:
        from core.permissions import can_manage
        assert can_manage(admin_user, target) is True

    def test_owner_can_manage(self, developer, target) -> None:
        from core.permissions import can_manage
        assert can_manage(developer, target) is True

    def test_owner_can_view(self, developer, target) -> None:
        from core.permissions import can_view
        assert can_view(developer, target) is True

    def test_stranger_cannot_view(self, other_dev, target) -> None:
        from core.permissions import can_view
        assert can_view(other_dev, target) is False

    def test_stranger_cannot_manage(self, other_dev, target) -> None:
        from core.permissions import can_manage
        assert can_manage(other_dev, target) is False

    def test_viewer_grant_allows_view_only(self, developer, other_dev, target) -> None:
        from core.permissions import can_manage, can_view
        from core.services import share_target

        share_target(developer, target, other_dev, "viewer")
        assert can_view(other_dev, target) is True
        assert can_manage(other_dev, target) is False

    def test_manager_grant_allows_manage(self, developer, other_dev, target) -> None:
        from core.permissions import can_manage, can_view
        from core.services import share_target

        share_target(developer, target, other_dev, "manager")
        assert can_view(other_dev, target) is True
        assert can_manage(other_dev, target) is True

    def test_targets_visible_to_admin(self, admin_user, target) -> None:
        from core.permissions import targets_visible_to

        qs = targets_visible_to(admin_user)
        assert target in qs

    def test_targets_visible_to_owner(self, developer, target) -> None:
        from core.permissions import targets_visible_to

        qs = targets_visible_to(developer)
        assert target in qs

    def test_targets_not_visible_to_stranger(self, other_dev, target) -> None:
        from core.permissions import targets_visible_to

        qs = targets_visible_to(other_dev)
        assert target not in qs

    def test_targets_visible_to_granted_user(self, developer, other_dev, target) -> None:
        from core.permissions import targets_visible_to
        from core.services import share_target

        share_target(developer, target, other_dev, "viewer")
        qs = targets_visible_to(other_dev)
        assert target in qs


# ---------------------------------------------------------------------------
# 4. 404 for hidden targets (existence not leaked)
# ---------------------------------------------------------------------------

@pytest.mark.django_db
class TestHiddenTargets:
    def test_hidden_target_returns_404(self, client: Client, other_dev, target) -> None:
        """A user with no access to a target receives 404, not 403."""
        client.force_login(other_dev)
        response = client.get(f"/targets/{target.pk}/")
        assert response.status_code == 404

    def test_visible_target_returns_200(self, client: Client, developer, target) -> None:
        """The target owner receives 200."""
        client.force_login(developer)
        response = client.get(f"/targets/{target.pk}/")
        assert response.status_code == 200


# ---------------------------------------------------------------------------
# 5. assert_can_scan
# ---------------------------------------------------------------------------

@pytest.mark.django_db
class TestAssertCanScan:
    def test_unverified_target_raises(self, developer, target) -> None:
        """assert_can_scan raises PermissionDenied for an unverified target."""
        from core.services import assert_can_scan

        assert not target.is_verified
        with pytest.raises(PermissionDenied, match="verified"):
            assert_can_scan(developer, target)

    def test_verified_target_without_access_raises(
        self, other_dev, verified_target
    ) -> None:
        """assert_can_scan raises PermissionDenied when user has no access."""
        from core.services import assert_can_scan

        with pytest.raises(PermissionDenied):
            assert_can_scan(other_dev, verified_target)

    def test_verified_target_with_manager_passes(
        self, developer, verified_target
    ) -> None:
        """assert_can_scan passes when the user is the owner and target is verified."""
        from core.services import assert_can_scan

        # Should not raise.
        assert_can_scan(developer, verified_target)

    def test_verified_target_with_viewer_access_raises(
        self, developer, other_dev, verified_target
    ) -> None:
        """assert_can_scan raises for a user with only viewer access."""
        from core.services import assert_can_scan, share_target

        share_target(developer, verified_target, other_dev, "viewer")
        with pytest.raises(PermissionDenied):
            assert_can_scan(other_dev, verified_target)


# ---------------------------------------------------------------------------
# 6. verify_target — mocked HTTP
# ---------------------------------------------------------------------------

@pytest.mark.django_db
class TestVerifyTarget:
    def test_verification_success(self, developer, target) -> None:
        """verify_target returns True when the token file matches."""
        from core.services import verify_target

        mock_response = MagicMock()
        mock_response.raw.read.return_value = target.verification_token.encode()

        with patch("core.services._ssrf_safe_resolve", return_value="93.184.216.34"), \
             patch("requests.get", return_value=mock_response):
            result = verify_target(developer, target)

        assert result is True
        target.refresh_from_db()
        assert target.is_verified is True

    def test_verification_wrong_token(self, developer, target) -> None:
        """verify_target returns False when the token does not match."""
        from core.services import verify_target

        mock_response = MagicMock()
        mock_response.raw.read.return_value = b"wrong-token"

        with patch("core.services._ssrf_safe_resolve", return_value="93.184.216.34"), \
             patch("requests.get", return_value=mock_response):
            result = verify_target(developer, target)

        assert result is False
        target.refresh_from_db()
        assert target.is_verified is False

    def test_verification_network_error(self, developer, target) -> None:
        """verify_target returns False on a network error."""
        import requests as req_lib
        from core.services import verify_target

        with patch("core.services._ssrf_safe_resolve", return_value="93.184.216.34"), \
             patch("requests.get", side_effect=req_lib.RequestException("timeout")):
            result = verify_target(developer, target)

        assert result is False

    def test_verification_logs_success(self, developer, target) -> None:
        """verify_target writes a 'target_verified' audit entry on success."""
        from core.models import AuditLog
        from core.services import verify_target

        mock_response = MagicMock()
        mock_response.raw.read.return_value = target.verification_token.encode()

        with patch("core.services._ssrf_safe_resolve", return_value="93.184.216.34"), \
             patch("requests.get", return_value=mock_response):
            verify_target(developer, target)

        assert AuditLog.objects.filter(
            action="target_verified", target=target
        ).exists()

    def test_verification_logs_failure(self, developer, target) -> None:
        """verify_target writes a 'target_verification_failed' audit entry on failure."""
        from core.models import AuditLog
        from core.services import verify_target

        mock_response = MagicMock()
        mock_response.raw.read.return_value = b"bad"

        with patch("core.services._ssrf_safe_resolve", return_value="93.184.216.34"), \
             patch("requests.get", return_value=mock_response):
            verify_target(developer, target)

        assert AuditLog.objects.filter(
            action="target_verification_failed", target=target
        ).exists()


# ---------------------------------------------------------------------------
# 7. SSRF protection
# ---------------------------------------------------------------------------

class TestSSRFProtection:
    """These tests do not hit the database and do not need @pytest.mark.django_db."""

    def test_loopback_blocked(self) -> None:
        from core.services import _is_private_address
        assert _is_private_address("127.0.0.1") is True

    def test_private_10_blocked(self) -> None:
        from core.services import _is_private_address
        assert _is_private_address("10.0.0.1") is True

    def test_link_local_blocked(self) -> None:
        from core.services import _is_private_address
        assert _is_private_address("169.254.169.254") is True

    def test_public_ip_allowed(self) -> None:
        from core.services import _is_private_address
        assert _is_private_address("93.184.216.34") is False

    @pytest.mark.django_db
    def test_hostname_resolving_to_private_blocked(self, developer, target) -> None:
        """When ALLOW_LOCAL_TARGETS is False, a hostname resolving to a private IP raises."""
        from django.conf import settings
        from core.services import verify_target

        original = getattr(settings, "ALLOW_LOCAL_TARGETS", False)
        settings.ALLOW_LOCAL_TARGETS = False
        try:
            with patch("core.services.socket.gethostbyname", return_value="10.0.0.1"):
                with pytest.raises(ValidationError, match="private"):
                    verify_target(developer, target)
        finally:
            settings.ALLOW_LOCAL_TARGETS = original

    @pytest.mark.django_db
    def test_redirects_not_followed(self, developer, target) -> None:
        """verify_target always passes allow_redirects=False to requests.get."""
        from core.services import verify_target

        mock_response = MagicMock()
        mock_response.raw.read.return_value = b"wrong"

        with patch("core.services._ssrf_safe_resolve", return_value="93.184.216.34"), \
             patch("requests.get", return_value=mock_response) as mock_get:
            verify_target(developer, target)

        call_kwargs = mock_get.call_args
        # allow_redirects is always passed as a keyword argument in our code.
        assert call_kwargs.kwargs.get("allow_redirects") is False

    @pytest.mark.django_db
    def test_invalid_scheme_raises(self, developer, target) -> None:
        """verify_target raises ValidationError for a non-http(s) URL."""
        from core.services import verify_target
        from core.models import Target

        target.url = "ftp://example.com"
        # Don't save — just test the scheme check in-memory.
        with pytest.raises(ValidationError, match="http"):
            verify_target(developer, target)


# ---------------------------------------------------------------------------
# 8. URL change resets is_verified
# ---------------------------------------------------------------------------

@pytest.mark.django_db
class TestUrlChangeResetsVerification:
    def test_url_change_resets_verified(self, verified_target) -> None:
        """Saving a target with a new URL resets is_verified to False."""
        assert verified_target.is_verified is True
        verified_target.url = "https://new-domain.example.com"
        verified_target.save()
        verified_target.refresh_from_db()
        assert verified_target.is_verified is False

    def test_name_change_does_not_reset_verified(self, verified_target) -> None:
        """Saving a target with only the name changed keeps is_verified."""
        assert verified_target.is_verified is True
        verified_target.name = "Renamed App"
        verified_target.save()
        verified_target.refresh_from_db()
        assert verified_target.is_verified is True


# ---------------------------------------------------------------------------
# 9. Failed login audit
# ---------------------------------------------------------------------------

@pytest.mark.django_db
class TestFailedLoginAudit:
    def test_failed_login_creates_audit_entry(self, client: Client) -> None:
        """A failed login attempt writes a user_login_failed AuditLog entry."""
        from core.models import AuditLog

        client.post("/accounts/login/", {
            "username": "nonexistent",
            "password": "wrongpassword",
        })
        assert AuditLog.objects.filter(
            action="user_login_failed",
            details__attempted_username="nonexistent",
        ).exists()

    def test_failed_login_does_not_store_password(self, client: Client) -> None:
        """The password must not appear in the AuditLog details."""
        from core.models import AuditLog

        client.post("/accounts/login/", {
            "username": "someone",
            "password": "super-secret-password",
        })
        entries = AuditLog.objects.filter(action="user_login_failed")
        for entry in entries:
            assert "super-secret-password" not in str(entry.details)


# ---------------------------------------------------------------------------
# 10. revoke_access
# ---------------------------------------------------------------------------

@pytest.mark.django_db
class TestRevokeAccess:
    def test_revoke_removes_grant(self, developer, other_dev, target) -> None:
        from core.models import TargetAccess
        from core.services import revoke_access, share_target

        share_target(developer, target, other_dev, "viewer")
        assert TargetAccess.objects.filter(target=target, user=other_dev).exists()

        revoke_access(developer, target, other_dev)
        assert not TargetAccess.objects.filter(target=target, user=other_dev).exists()

    def test_revoke_nonexistent_raises(self, developer, other_dev, target) -> None:
        from core.services import revoke_access

        with pytest.raises(ValidationError):
            revoke_access(developer, target, other_dev)

    def test_non_manager_cannot_revoke(self, other_dev, viewer_user, target) -> None:
        from core.services import revoke_access

        with pytest.raises(PermissionDenied):
            revoke_access(other_dev, target, viewer_user)
