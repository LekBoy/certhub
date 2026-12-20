from django.contrib.auth import views as auth_views
from django.urls import path

from . import auth_views as auth_login
from . import certs, manage, views

app_name = "portal"
urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("certhub/", views.module_home, {"key": "certhub"}, name="certhub_home"),
    path("certhub/certificates/", views.certificates, name="certificates"),
    path("certhub/certificates/new/", certs.certificate_create, name="certificate_create"),
    path("certhub/certificates/<int:pk>/", certs.certificate_edit, name="certificate_edit"),
    path("certhub/certificates/<int:pk>/download/", certs.certificate_download, name="certificate_download"),
    path("certhub/certificates/<int:pk>/test/", certs.certificate_test, name="certificate_test"),
    path("certhub/certificates/<int:pk>/delete/", certs.certificate_delete, name="certificate_delete"),
    path("certhub/history/", views.history, name="history"),
    path("certhub/tokens/", views.tokens, name="tokens"),
    path("certhub/tokens/<int:pk>/revoke/", views.revoke_token, name="revoke_token"),
    path("account/", manage.account, name="account"),
    path("account/password/", manage.PasswordChange.as_view(), name="password"),
    path("manage/users/", manage.users, name="users"),
    path("manage/users/new/", manage.user_create, name="user_create"),
    path("manage/users/<int:pk>/", manage.user_edit, name="user_edit"),
    path("manage/users/<int:pk>/reset-password/", manage.user_reset_password, name="user_reset_password"),
    path("manage/users/<int:pk>/unlock/", manage.user_unlock, name="user_unlock"),
    path("manage/users/<int:pk>/delete/", manage.user_delete, name="user_delete"),
    path("manage/groups/", manage.groups, name="groups"),
    path("manage/groups/new/", manage.group_create, name="group_create"),
    path("manage/groups/<int:pk>/", manage.group_edit, name="group_edit"),
    path("manage/groups/<int:pk>/delete/", manage.group_delete, name="group_delete"),
    path("certhub/tokens/all/", manage.tokens_all, name="tokens_all"),
    path("certhub/tokens/all/<int:pk>/revoke/", manage.token_revoke, name="token_revoke"),
    path("certhub/settings/", manage.settings_page, name="settings"),
    path("manage/notifications/", manage.notifications, name="notifications"),
    path("manage/notifications/test/", manage.notifications_test, name="notifications_test"),
    path("manage/notifications/run/", manage.notifications_run, name="notifications_run"),
    path("manage/audit/", manage.audit_log, name="audit"),
    path("manage/audit/export.<str:fmt>", manage.audit_export, name="audit_export"),
    path("manage/modules/", manage.modules_page, name="modules"),
    path("manage/modules/<str:key>/toggle/", manage.module_toggle, name="module_toggle"),
    path("manage/modules/<str:key>/rename/", manage.module_rename, name="module_rename"),
    path("manage/modules/<str:key>/image/", manage.module_image_set, name="module_image_set"),
    path("manage/modules/<str:key>/image/reset/", manage.module_image_reset, name="module_image_reset"),
    path("manage/modules/<str:key>/move/<str:direction>/", manage.module_move, name="module_move"),
    path("module-image/<str:key>/", views.module_image, name="module_image"),
    path("login/", auth_login.InfraLoginView.as_view(), name="login"),
    path("logout/", auth_views.LogoutView.as_view(), name="logout"),
]
