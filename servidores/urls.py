from django.urls import path

from . import views

app_name = "servidores"
urlpatterns = [
    path("", views.server_list, name="list"),
    path("programas/", views.program_search, name="programs"),
    path("programas/ver/", views.program_detail, name="program"),
    path("programas/ver/export.csv", views.program_export, name="program_export"),
    path("<int:pk>/", views.server_detail, name="detail"),
    path("<int:pk>/programs.csv", views.server_programs_export, name="programs_export"),
    path("add/", views.server_add, name="add"),
    path("import/", views.server_import, name="import"),
]
