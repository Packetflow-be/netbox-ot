from django.urls import path

from netbox.api.routers import NetBoxRouter

from . import views

router = NetBoxRouter()
router.register('zones', views.ZoneViewSet)
router.register('conduits', views.ConduitViewSet)
router.register('flows', views.FlowViewSet)
router.register('flow-hops', views.FlowHopViewSet)
router.register('risk-assessments', views.RiskAssessmentViewSet)
router.register('risk-scenarios', views.RiskScenarioViewSet)
router.register('system-requirements', views.SystemRequirementViewSet)
router.register('requirement-statuses', views.RequirementStatusViewSet)
router.register('fieldbuses', views.FieldbusViewSet)
router.register('industrial-services', views.IndustrialServiceViewSet)
router.register('advisories', views.AdvisoryViewSet)
router.register('advisory-matches', views.AdvisoryMatchViewSet)

urlpatterns = router.urls + [
    path('access-map/', views.AccessMapAPIView.as_view(), name='accessmap'),
    path('checks/', views.ChecksAPIView.as_view(), name='checks'),
    path('register/', views.RegisterAPIView.as_view(), name='register'),
    path('overview/', views.OverviewAPIView.as_view(), name='overview'),
    path('firewall-rules/', views.FirewallRulesAPIView.as_view(), name='firewall_rules'),
    path('machine-drawing/', views.MachineDrawingAPIView.as_view(), name='machine_drawing'),
]
