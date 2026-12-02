"""AppConfig for the core app."""

from django.apps import AppConfig


class CoreConfig(AppConfig):
    """Configuration for the core app."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "core"

    def ready(self) -> None:
        """Connect signal handlers when Django starts."""
        import core.signals  # noqa: F401
