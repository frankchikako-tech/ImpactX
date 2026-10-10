"""Django admin restricted to administrators, with login through allauth.

Admin sign-in goes through the allauth login view so it inherits rate limiting,
mandatory email verification and audit logging. The admin is a fallback tool:
privilege changes happen in the staff console via apps.access.services.
"""

from __future__ import annotations

from urllib.parse import urlencode

from django.contrib.admin import AdminSite
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.urls import reverse

from .policy import has_perm
from .roles import Perm


class ImpactXAdminSite(AdminSite):
    site_header = "ImpactX administration"
    site_title = "ImpactX admin"
    index_title = "Administration"

    def has_permission(self, request: HttpRequest) -> bool:
        user = request.user
        return bool(
            user.is_authenticated
            and user.is_active
            and user.is_staff
            and has_perm(user, Perm.ADMIN_SITE)
        )

    def login(self, request: HttpRequest, extra_context: object = None) -> HttpResponse:
        if request.user.is_authenticated:
            # Signed in but not an administrator: no admin login form to retry against.
            return HttpResponseRedirect(reverse("accounts:dashboard"))
        # allauth validates `next` against ALLOWED_HOSTS before redirecting.
        query = urlencode({"next": request.GET.get("next") or reverse("admin:index")})
        return HttpResponseRedirect(f"{reverse('account_login')}?{query}")
