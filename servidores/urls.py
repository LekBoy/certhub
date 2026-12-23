from django.urls import path

from . import views

app_name = "servidores"
urlpatterns = [
    path("", views.server_list, name="list"),
    path("add/", views.server_add, name="add"),
    path("import/", views.server_import, name="import"),
]
