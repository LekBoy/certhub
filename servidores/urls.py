from django.urls import path

from . import views

app_name = "servidores"
urlpatterns = [
    path("", views.server_list, name="list"),
]
