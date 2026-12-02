"""Admin registration for core models."""

from django.contrib import admin, messages
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin

from core.models import AuditLog, Target, TargetAccess, User
from core.services import log_action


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


@admin.action(description="Mark selected targets as verified (admin override)")
def mark_verified(modeladmin, request, queryset):
    """Admin action: set is_verified=True and write an audit entry for each target."""
    count = 0
    for target in queryset:
        if not target.is_verified:
            target.is_verified = True
            target.save(update_fields=["is_verified"])
            log_action(
                user=request.user,
                action="target_verified_admin_override",
                target=target,
                details={"admin": request.user.username},
            )
            count += 1
    messages.success(request, f"{count} target(s) marked as verified.")


@admin.register(Target)
class TargetAdmin(admin.ModelAdmin):
    """Admin view for scan targets."""

    list_display = ("name", "url", "owner", "is_verified", "created_at")
    list_filter = ("is_verified",)
    search_fields = ("name", "url", "owner__username")
    readonly_fields = ("verification_token", "created_at")
    actions = [mark_verified]


@admin.register(TargetAccess)
class TargetAccessAdmin(admin.ModelAdmin):
    """Admin view for target access grants."""

    list_display = ("target", "user", "level", "granted_by", "created_at")
    list_filter = ("level",)
    search_fields = ("target__name", "user__username")
    readonly_fields = ("created_at",)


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
