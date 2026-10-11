from django import forms

from .roles import Role


class RoleChangeForm(forms.Form):
    """The role is validated against the server-side Role list. The target user
    comes from the URL and is authorised separately; never from a form field."""

    role = forms.ChoiceField(choices=Role.choices)
    reason = forms.CharField(max_length=200, required=False)


class SuspendForm(forms.Form):
    reason = forms.CharField(max_length=200, required=False)


class MFAResetForm(forms.Form):
    reason = forms.CharField(min_length=10, max_length=200)
