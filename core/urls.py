"""URL routes for the core app."""

from django.contrib.auth import views as auth_views
from django.urls import path

from core import views

urlpatterns = [
    # Auth
    path("accounts/login/", auth_views.LoginView.as_view(template_name="core/login.html"), name="login"),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("accounts/signup/", views.signup, name="signup"),
    # Targets
    path("targets/", views.target_list, name="target_list"),
    path("targets/create/", views.target_create, name="target_create"),
    path("targets/<int:pk>/", views.target_detail, name="target_detail"),
    path("targets/<int:pk>/edit/", views.target_edit, name="target_edit"),
    path("targets/<int:pk>/delete/", views.target_delete, name="target_delete"),
    path("targets/<int:pk>/verify/", views.target_verify, name="target_verify"),
]
