"""Root URL configuration. Each module owns its own URLconf."""

from django.conf import settings
from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("", include("apps.public.urls")),
    path("health/", include("apps.core.urls")),
    # allauth (login, logout, signup, password reset/change, email, 2fa) and our own
    # signed-in pages share the /account/ prefix. Ours come first: the only overlap,
    # /account/sessions/, deliberately shadows allauth's session page (ADR-019).
    path("account/", include("apps.accounts.urls")),
    path("account/", include("allauth.urls")),
    path("staff/", include("apps.access.urls")),
    path(settings.ADMIN_URL_PATH, admin.site.urls),
]

handler400 = "apps.core.views.bad_request"
handler403 = "apps.core.views.permission_denied"
handler404 = "apps.core.views.page_not_found"
# allauth looks this up for its rate limiter.
handler429 = "apps.core.views.too_many_requests"
handler500 = "apps.core.views.server_error"
