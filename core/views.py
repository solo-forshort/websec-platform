"""Views for the core app: sign-up, targets CRUD, verification, sharing."""

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import Http404
from django.shortcuts import redirect, render

from core.forms import ShareTargetForm, SignUpForm, TargetCreateForm, TargetEditForm
from core.models import Target, TargetAccess
from core.permissions import can_manage, can_view, targets_visible_to
from core.services import log_action, register_target, revoke_access, share_target, verify_target


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

def signup(request):
    """Sign-up page. Newly created accounts always get role 'developer'."""
    if request.user.is_authenticated:
        return redirect("target_list")

    if request.method == "POST":
        form = SignUpForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            log_action(user=user, action="user_signup")
            return redirect("target_list")
    else:
        form = SignUpForm()

    return render(request, "core/signup.html", {"form": form})


# ---------------------------------------------------------------------------
# Target list
# ---------------------------------------------------------------------------

@login_required
def target_list(request):
    """List all targets visible to the current user."""
    targets = targets_visible_to(request.user).order_by("name").select_related("owner")
    # Annotate each target with the current user's effective access level.
    annotated = []
    for target in targets:
        if request.user.role == "admin" or target.owner_id == request.user.pk:
            level = "manager"
        else:
            try:
                grant = TargetAccess.objects.get(target=target, user=request.user)
                level = grant.level
            except TargetAccess.DoesNotExist:
                level = "viewer"
        annotated.append((target, level))

    return render(request, "core/target_list.html", {"targets": annotated})


# ---------------------------------------------------------------------------
# Create target
# ---------------------------------------------------------------------------

@login_required
def target_create(request):
    """Create a new scan target owned by the current user."""
    if request.method == "POST":
        form = TargetCreateForm(request.POST)
        if form.is_valid():
            target = register_target(
                user=request.user,
                name=form.cleaned_data["name"],
                url=form.cleaned_data["url"],
            )
            messages.success(request, f"Target '{target.name}' created.")
            return redirect("target_detail", pk=target.pk)
    else:
        form = TargetCreateForm()

    return render(request, "core/target_create.html", {"form": form})


# ---------------------------------------------------------------------------
# Target detail
# ---------------------------------------------------------------------------

@login_required
def target_detail(request, pk: int):
    """Show target details, verification instructions, and sharing controls."""
    target = _get_visible_or_404(request.user, pk)
    user_can_manage = can_manage(request.user, target)

    # Sharing form (POST).
    share_form = ShareTargetForm()
    if request.method == "POST" and user_can_manage:
        action = request.POST.get("form_action")

        if action == "share":
            share_form = ShareTargetForm(request.POST)
            if share_form.is_valid():
                grantee = share_form.cleaned_data["username"]
                level = share_form.cleaned_data["level"]
                try:
                    share_target(request.user, target, grantee, level)
                    messages.success(
                        request, f"Access granted to {grantee.username} ({level})."
                    )
                except (PermissionDenied, ValidationError) as exc:
                    messages.error(request, str(exc))
                return redirect("target_detail", pk=pk)

        elif action == "revoke":
            from django.contrib.auth import get_user_model
            User = get_user_model()
            grantee_id = request.POST.get("grantee_id")
            try:
                grantee = User.objects.get(pk=grantee_id)
                revoke_access(request.user, target, grantee)
                messages.success(request, f"Access revoked for {grantee.username}.")
            except (User.DoesNotExist, PermissionDenied, ValidationError) as exc:
                messages.error(request, str(exc))
            return redirect("target_detail", pk=pk)

    grants = (
        TargetAccess.objects.filter(target=target)
        .select_related("user", "granted_by")
        .order_by("user__username")
    )

    # Build the well-known path for display.
    from urllib.parse import urlparse
    parsed = urlparse(target.url)
    well_known_path = "/.well-known/websec-verify.txt"
    well_known_url = f"{parsed.scheme}://{parsed.netloc}{well_known_path}"

    return render(
        request,
        "core/target_detail.html",
        {
            "target": target,
            "user_can_manage": user_can_manage,
            "grants": grants,
            "share_form": share_form,
            "well_known_url": well_known_url,
        },
    )


# ---------------------------------------------------------------------------
# Verify target
# ---------------------------------------------------------------------------

@login_required
def target_verify(request, pk: int):
    """Trigger ownership verification for a target (POST only)."""
    if request.method != "POST":
        return redirect("target_detail", pk=pk)

    target = _get_visible_or_404(request.user, pk)
    if not can_manage(request.user, target):
        raise PermissionDenied

    try:
        success = verify_target(request.user, target)
        if success:
            messages.success(request, "Target verified successfully.")
        else:
            messages.error(
                request,
                "Verification failed. Make sure the token file is reachable at "
                "the well-known URL and contains only the token.",
            )
    except ValidationError as exc:
        messages.error(request, str(exc))

    return redirect("target_detail", pk=pk)


# ---------------------------------------------------------------------------
# Edit target
# ---------------------------------------------------------------------------

@login_required
def target_edit(request, pk: int):
    """Edit a target's name or URL (managers and admins only)."""
    target = _get_visible_or_404(request.user, pk)
    if not can_manage(request.user, target):
        raise PermissionDenied

    if request.method == "POST":
        form = TargetEditForm(request.POST, instance=target)
        if form.is_valid():
            old_url = target.url
            updated = form.save()
            log_action(
                user=request.user,
                action="target_updated",
                target=updated,
                details={"old_url": old_url, "new_url": updated.url},
            )
            messages.success(request, "Target updated.")
            return redirect("target_detail", pk=pk)
    else:
        form = TargetEditForm(instance=target)

    return render(request, "core/target_edit.html", {"form": form, "target": target})


# ---------------------------------------------------------------------------
# Delete target
# ---------------------------------------------------------------------------

@login_required
def target_delete(request, pk: int):
    """Delete a target (owner or admin only)."""
    target = _get_visible_or_404(request.user, pk)

    # Only the owner or an admin may delete.
    if not (request.user.role == "admin" or target.owner_id == request.user.pk):
        raise PermissionDenied

    if request.method == "POST":
        name = target.name
        log_action(
            user=request.user,
            action="target_deleted",
            details={"name": name, "url": target.url},
        )
        target.delete()
        messages.success(request, f"Target '{name}' deleted.")
        return redirect("target_list")

    return render(request, "core/target_delete.html", {"target": target})


# ---------------------------------------------------------------------------
# Private helper
# ---------------------------------------------------------------------------

def _get_visible_or_404(user, pk: int) -> Target:
    """Return the Target if the user can see it, raising Http404 otherwise.

    This prevents leaking the existence of targets the user has no access to.
    """
    try:
        target = Target.objects.get(pk=pk)
    except Target.DoesNotExist:
        raise Http404
    if not can_view(user, target):
        raise Http404
    return target
