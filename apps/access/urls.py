from django.urls import path

from . import views

app_name = "access"

urlpatterns = [
    path("", views.index, name="index"),
    path("users/", views.user_list, name="users"),
    path("users/<uuid:public_id>/", views.user_detail, name="user_detail"),
    path("users/<uuid:public_id>/roles/grant/", views.grant_role, name="grant_role"),
    path("users/<uuid:public_id>/roles/revoke/", views.revoke_role, name="revoke_role"),
    path("users/<uuid:public_id>/suspend/", views.suspend, name="suspend"),
    path("users/<uuid:public_id>/reactivate/", views.reactivate, name="reactivate"),
    path("users/<uuid:public_id>/mfa/reset/", views.reset_mfa, name="reset_mfa"),
    path("users/<uuid:public_id>/sessions/revoke/", views.revoke_sessions, name="revoke_sessions"),
    path("audit/", views.audit_log, name="audit"),
]
