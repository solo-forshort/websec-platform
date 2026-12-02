"""Root URL configuration for the secplatform project."""

from django.contrib import admin
from django.urls import include, path
from django.views.generic import RedirectView

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", RedirectView.as_view(url="/targets/", permanent=False)),
    path("", include("core.urls")),
]
