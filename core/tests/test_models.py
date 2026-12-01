"""Tests for core models and services."""

import pytest
from django.contrib.auth import get_user_model

User = get_user_model()


@pytest.mark.django_db
class TestUserDefaultRole:
    """Custom user model defaults."""

    def test_default_role_is_developer(self) -> None:
        """A new user gets the 'developer' role unless specified otherwise."""
        user = User.objects.create_user(username="alice", password="testpass123")
        assert user.role == "developer"

    def test_role_can_be_set_to_admin(self) -> None:
        """A user can be explicitly created with the 'admin' role."""
        user = User.objects.create_user(
            username="bob", password="testpass123", role="admin"
        )
        assert user.role == "admin"

    def test_role_can_be_set_to_viewer(self) -> None:
        """A user can be explicitly created with the 'viewer' role."""
        user = User.objects.create_user(
            username="carol", password="testpass123", role="viewer"
        )
        assert user.role == "viewer"


@pytest.mark.django_db
class TestTargetTokenGeneration:
    """Target verification token is generated automatically."""

    def test_token_generated_on_creation(self) -> None:
        """A verification token is set when a Target is first saved."""
        from core.models import Target

        owner = User.objects.create_user(username="dave", password="testpass123")
        target = Target.objects.create(
            name="My App", url="https://example.com", owner=owner
        )
        assert target.verification_token != ""
        assert len(target.verification_token) == 64  # 32 bytes hex-encoded

    def test_token_is_unique_per_target(self) -> None:
        """Two targets created for the same owner receive different tokens."""
        from core.models import Target

        owner = User.objects.create_user(username="eve", password="testpass123")
        t1 = Target.objects.create(name="App 1", url="https://app1.example.com", owner=owner)
        t2 = Target.objects.create(name="App 2", url="https://app2.example.com", owner=owner)
        assert t1.verification_token != t2.verification_token

    def test_token_not_overwritten_on_resave(self) -> None:
        """Saving a target a second time does not change its token."""
        from core.models import Target

        owner = User.objects.create_user(username="frank", password="testpass123")
        target = Target.objects.create(
            name="Stable App", url="https://stable.example.com", owner=owner
        )
        original_token = target.verification_token
        target.name = "Stable App (renamed)"
        target.save()
        target.refresh_from_db()
        assert target.verification_token == original_token


@pytest.mark.django_db
class TestLogAction:
    """core.services.log_action creates AuditLog records correctly."""

    def test_creates_audit_log_entry(self) -> None:
        """log_action saves a record to the database."""
        from core.models import AuditLog
        from core.services import log_action

        user = User.objects.create_user(username="grace", password="testpass123")
        log_action(user=user, action="test_action")
        assert AuditLog.objects.filter(user=user, action="test_action").exists()

    def test_stores_details(self) -> None:
        """log_action stores the details dict in the AuditLog."""
        from core.models import AuditLog
        from core.services import log_action

        user = User.objects.create_user(username="heidi", password="testpass123")
        log_action(user=user, action="scan_started", details={"scan_type": "zap"})
        entry = AuditLog.objects.get(user=user, action="scan_started")
        assert entry.details == {"scan_type": "zap"}

    def test_works_without_user(self) -> None:
        """log_action accepts user=None for system-initiated actions."""
        from core.models import AuditLog
        from core.services import log_action

        log_action(user=None, action="system_check")
        assert AuditLog.objects.filter(user=None, action="system_check").exists()

    def test_links_target(self) -> None:
        """log_action stores the associated Target when provided."""
        from core.models import AuditLog, Target
        from core.services import log_action

        user = User.objects.create_user(username="ivan", password="testpass123")
        target = Target.objects.create(
            name="Linked App", url="https://linked.example.com", owner=user
        )
        log_action(user=user, action="target_verified", target=target)
        entry = AuditLog.objects.get(user=user, action="target_verified")
        assert entry.target == target
