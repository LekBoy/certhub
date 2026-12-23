from django.urls import path

from . import views

app_name = "servidores"
urlpatterns = [
    path("", views.server_list, name="list"),
    path("<int:pk>/", views.server_detail, name="detail"),
    path("<int:pk>/programs.csv", views.server_programs_export, name="programs_export"),
    path("add/", views.server_add, name="add"),
    path("import/", views.server_import, name="import"),
]
