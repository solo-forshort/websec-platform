"""Models for the core app: User, Target, AuditLog."""

import secrets
from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    """Extended user model with a platform role."""

    class Role(models.TextChoices):
        ADMIN = "admin", "Admin"
        DEVELOPER = "developer", "Developer"
        VIEWER = "viewer", "Viewer"

    role = models.CharField(
        max_length=20,
        choices=Role.choices,
        default=Role.DEVELOPER,
    )

    def __str__(self) -> str:
        return f"{self.username} ({self.role})"


class Target(models.Model):
    """A web application registered by a developer for scanning."""

    name = models.CharField(max_length=255)
    url = models.URLField(max_length=2048)
    owner = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="targets",
    )
    is_verified = models.BooleanField(default=False)
    verification_token = models.CharField(max_length=64, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def save(self, *args, **kwargs) -> None:
        """Generate a verification token on first save if one is not set."""
        if not self.verification_token:
            self.verification_token = secrets.token_hex(32)
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.name} ({self.url})"


class AuditLog(models.Model):
    """Immutable record of every security-relevant action on the platform."""

    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_logs",
    )
    action = models.TextField()
    target = models.ForeignKey(
        Target,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_logs",
    )
    details = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"[{self.created_at}] {self.user} — {self.action}"
