"""Admin registration for core models."""

from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin

from core.models import AuditLog, Target, User


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    """Admin view for the custom User model."""

    list_display = ("username", "email", "role", "is_staff", "is_active")
    list_filter = ("role", "is_staff", "is_active")
    fieldsets = BaseUserAdmin.fieldsets + (  # type: ignore[operator]
        ("Platform role", {"fields": ("role",)}),
    )
    add_fieldsets = BaseUserAdmin.add_fieldsets + (  # type: ignore[operator]
        ("Platform role", {"fields": ("role",)}),
    )


@admin.register(Target)
class TargetAdmin(admin.ModelAdmin):
    """Admin view for scan targets."""

    list_display = ("name", "url", "owner", "is_verified", "created_at")
    list_filter = ("is_verified",)
    search_fields = ("name", "url", "owner__username")
    readonly_fields = ("verification_token", "created_at")


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    """Admin view for the audit log — read-only."""

    list_display = ("created_at", "user", "action", "target")
    list_filter = ("action",)
    search_fields = ("action", "user__username")
    readonly_fields = ("user", "action", "target", "details", "created_at")

    def has_add_permission(self, request) -> bool:  # type: ignore[override]
        return False

    def has_change_permission(self, request, obj=None) -> bool:  # type: ignore[override]
        return False
