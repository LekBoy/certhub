from django.urls import path

from . import views

app_name = "servidores"
urlpatterns = [
    path("", views.server_list, name="list"),
    path("programas/", views.program_search, name="programs"),
    path("programas/ver/", views.program_detail, name="program"),
    path("programas/ver/export.csv", views.program_export, name="program_export"),
    path("vulnerabilidades/", views.vuln_list, name="vulns"),
    path("vulnerabilidades/nova/", views.vuln_add, name="vuln_add"),
    path("vulnerabilidades/destinatarios/", views.vuln_recipients, name="vuln_recipients"),
    path("vulnerabilidades/destinatarios/dominios/", views.vuln_domains, name="vuln_domains"),
    path("vulnerabilidades/destinatarios/teste/", views.vuln_test_email, name="vuln_test_email"),
    path("vulnerabilidades/destinatarios/<int:pk>/alternar/", views.vuln_recipient_toggle, name="vuln_recipient_toggle"),
    path("vulnerabilidades/destinatarios/<int:pk>/apagar/", views.vuln_recipient_delete, name="vuln_recipient_delete"),
    path("vulnerabilidades/<int:pk>/enviar/", views.vuln_send, name="vuln_send"),
    path("vulnerabilidades/<int:pk>/", views.vuln_detail, name="vuln"),
    path("vulnerabilidades/<int:pk>/editar/", views.vuln_edit, name="vuln_edit"),
    path("vulnerabilidades/<int:pk>/apagar/", views.vuln_delete, name="vuln_delete"),
    path("vulnerabilidades/<int:pk>/export.csv", views.vuln_export, name="vuln_export"),
    path("<int:pk>/", views.server_detail, name="detail"),
    path("<int:pk>/programs.csv", views.server_programs_export, name="programs_export"),
    path("add/", views.server_add, name="add"),
    path("import/", views.server_import, name="import"),
]
