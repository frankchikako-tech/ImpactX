"""Root URL configuration. Each module owns its own URLconf."""

from django.conf import settings
from django.contrib import admin
from django.urls import include, path

admin.site.site_header = "ImpactX administration"
admin.site.site_title = "ImpactX admin"

urlpatterns = [
    path("", include("apps.public.urls")),
    path("health/", include("apps.core.urls")),
    path(settings.ADMIN_URL_PATH, admin.site.urls),
]

handler400 = "apps.core.views.bad_request"
handler403 = "apps.core.views.permission_denied"
handler404 = "apps.core.views.page_not_found"
handler500 = "apps.core.views.server_error"
