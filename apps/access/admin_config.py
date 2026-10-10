"""Loaded from INSTALLED_APPS, so it must not import models (apps aren't ready)."""

from django.contrib.admin.apps import AdminConfig


class ImpactXAdminConfig(AdminConfig):
    default_site = "apps.access.admin_site.ImpactXAdminSite"
