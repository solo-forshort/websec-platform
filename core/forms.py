"""Forms for the core app."""

from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import UserCreationForm

from core.models import Target

User = get_user_model()


class SignUpForm(UserCreationForm):
    """Registration form. Always creates a user with role 'developer'."""

    email = forms.EmailField(required=False, label="Email (optional)")

    class Meta(UserCreationForm.Meta):
        model = User
        fields = ("username", "email", "password1", "password2")

    def save(self, commit: bool = True) -> User:
        """Force role to 'developer' regardless of any submitted value."""
        user = super().save(commit=False)
        user.role = User.Role.DEVELOPER
        if commit:
            user.save()
        return user


class TargetCreateForm(forms.ModelForm):
    """Form for creating a new scan target."""

    class Meta:
        model = Target
        fields = ("name", "url")
        widgets = {
            "url": forms.URLInput(attrs={"placeholder": "https://example.com"}),
        }


class TargetEditForm(forms.ModelForm):
    """Form for editing an existing scan target's name or URL."""

    class Meta:
        model = Target
        fields = ("name", "url")


class ShareTargetForm(forms.Form):
    """Form for granting another user access to a target."""

    username = forms.CharField(
        max_length=150,
        label="Username",
        help_text="The username of the person you want to share with.",
    )
    level = forms.ChoiceField(
        choices=[("viewer", "Viewer"), ("manager", "Manager")],
        label="Access level",
    )

    def clean_username(self) -> User:
        """Resolve username to a User instance."""
        username = self.cleaned_data["username"]
        try:
            return User.objects.get(username=username)
        except User.DoesNotExist:
            raise forms.ValidationError(f"No user with username '{username}' exists.")
