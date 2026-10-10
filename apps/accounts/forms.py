from typing import ClassVar

from django import forms

from .models import User


class ProfileForm(forms.ModelForm[User]):
    """Self-service profile. An explicit allowlist: email, roles, status and
    identifiers can never be changed through this form, whatever is posted."""

    class Meta:
        model = User
        fields = ("full_name", "preferred_name")
        labels: ClassVar = {"full_name": "Full name", "preferred_name": "Preferred name"}
        help_texts: ClassVar = {"preferred_name": "What you'd like us to call you. Optional."}
        widgets: ClassVar = {
            "full_name": forms.TextInput(attrs={"autocomplete": "name"}),
            "preferred_name": forms.TextInput(attrs={"autocomplete": "nickname"}),
        }
