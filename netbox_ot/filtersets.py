
import django_filters
from django.db.models import Func, Q, TextField, Value
from django.utils import timezone
from django.utils.translation import gettext as _

from dcim.models import Device, Manufacturer, Module, Site
from ipam.models import Prefix, Service
from netbox.filtersets import PrimaryModelFilterSet
from tenancy.filtersets import TenancyFilterSet
from tenancy.models import Contact
from utilities.filtersets import register_filterset
from virtualization.models import VirtualMachine
from vpn.models import Tunnel

from . import exposure, sl, staleness
from .choices import (
    AccessChoices,
    AdvisoryMatchedOnChoices,
    AdvisoryMatchStatusChoices,
    ConnectionChoices,
    FieldbusMediumChoices,
    FlowAllowedChoices,
    FlowProtocolChoices,
    FoundationalRequirementChoices,
    IndustrialProtocolChoices,
    PurdueLevelChoices,
    RequirementEditionChoices,
    RequirementStatusChoices,
    RiskAssessmentKindChoices,
    RiskAssessmentStatusChoices,
    RiskLevelChoices,
    ServiceRoleChoices,
    ThreatSourceChoices,
    ZoneTypeChoices,
)
from .models import (
    Advisory,
    AdvisoryMatch,
    Conduit,
    Fieldbus,
    Flow,
    FlowHop,
    IndustrialService,
    RequirementStatus,
    RiskAssessment,
    RiskScenario,
    SystemRequirement,
    Zone,
)

__all__ = (
    'AdvisoryFilterSet', 'AdvisoryMatchFilterSet', 'ConduitFilterSet', 'FieldbusFilterSet', 'FlowFilterSet',
    'FlowHopFilterSet', 'IndustrialServiceFilterSet', 'RequirementStatusFilterSet', 'RiskAssessmentFilterSet',
    'RiskScenarioFilterSet', 'SystemRequirementFilterSet', 'ZoneFilterSet',
)


class SecurityLevelFilterMixin(django_filters.FilterSet):
    """Filters shared by zones and conduits: SL-T set, SL-A below SL-T, accountable person."""
    has_sl_target = django_filters.BooleanFilter(
        field_name='sl_target', lookup_expr='isnull', exclude=True, label=_('Has an SL-T'),
    )
    has_sl_achieved = django_filters.BooleanFilter(
        field_name='sl_achieved', lookup_expr='isnull', exclude=True, label=_('Has an SL-A'),
    )
    sl_gap = django_filters.BooleanFilter(method='filter_sl_gap', label=_('SL-A below SL-T'))
    has_accountable = django_filters.BooleanFilter(
        field_name='accountable', lookup_expr='isnull', exclude=True, label=_('Has an accountable person'),
    )
    accountable_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Contact.objects.all(),
        distinct=False,
        label=_('Accountable (ID)'),
    )

    def filter_sl_gap(self, queryset, name, value):
        if value is None:
            return queryset
        q = sl.gap_q('sl_achieved', 'sl_target')
        return queryset.filter(q) if value else queryset.exclude(q)


def port_mappings_q(field, port):
    """Q matching a port number (any transport) in a port_mappings array at `field`."""
    from ipam.choices import ServiceProtocolChoices
    return Q(**{f'{field}__overlap': [f'{proto}/{int(port)}' for proto in ServiceProtocolChoices.values()]})


@register_filterset
class ZoneFilterSet(SecurityLevelFilterMixin, PrimaryModelFilterSet, TenancyFilterSet):
    site_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Site.objects.all(),
        distinct=False,
        label=_('Site (ID)'),
    )
    site = django_filters.ModelMultipleChoiceFilter(
        field_name='site__slug',
        queryset=Site.objects.all(),
        distinct=False,
        to_field_name='slug',
        label=_('Site (slug)'),
    )
    zone_type = django_filters.MultipleChoiceFilter(choices=ZoneTypeChoices, distinct=False)
    purdue_level = django_filters.MultipleChoiceFilter(choices=PurdueLevelChoices, distinct=False)
    parent_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Zone.objects.all(),
        distinct=False,
        label=_('Parent zone (ID)'),
    )
    device_id = django_filters.ModelMultipleChoiceFilter(
        field_name='devices',
        queryset=Device.objects.all(),
        label=_('Device (ID)'),
    )
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(
        field_name='virtual_machines',
        queryset=VirtualMachine.objects.all(),
        label=_('Virtual machine (ID)'),
    )
    prefix_id = django_filters.ModelMultipleChoiceFilter(
        field_name='prefixes',
        queryset=Prefix.objects.all(),
        label=_('Prefix (ID)'),
    )
    conduit_id = django_filters.ModelMultipleChoiceFilter(
        field_name='conduits',
        queryset=Conduit.objects.all(),
        label=_('Conduit (ID)'),
    )

    class Meta:
        model = Zone
        fields = ('id', 'name', 'slug', 'wireless', 'temporary_devices', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value) |
            Q(slug__icontains=value) |
            Q(description__icontains=value) |
            Q(comments__icontains=value)
        )


@register_filterset
class ConduitFilterSet(SecurityLevelFilterMixin, PrimaryModelFilterSet):
    site_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Site.objects.all(),
        distinct=False,
        label=_('Site (ID)'),
    )
    site = django_filters.ModelMultipleChoiceFilter(
        field_name='site__slug',
        queryset=Site.objects.all(),
        distinct=False,
        to_field_name='slug',
        label=_('Site (slug)'),
    )
    zone_id = django_filters.ModelMultipleChoiceFilter(
        field_name='zones',
        queryset=Zone.objects.all(),
        label=_('Zone (ID)'),
    )
    enforcing_device_id = django_filters.ModelMultipleChoiceFilter(
        field_name='enforcing_devices',
        queryset=Device.objects.all(),
        label=_('Enforcing device (ID)'),
    )
    enforcing_virtual_machine_id = django_filters.ModelMultipleChoiceFilter(
        field_name='enforcing_virtual_machines',
        queryset=VirtualMachine.objects.all(),
        label=_('Enforcing virtual machine (ID)'),
    )

    class Meta:
        model = Conduit
        fields = ('id', 'name', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value) |
            Q(description__icontains=value) |
            Q(comments__icontains=value)
        )


def _topics_text():
    """A flow's topics as one text, so "a topic contains X" stays a plain filter in one query."""
    return Func('topics', Value('\n'), function='array_to_string', output_field=TextField())


@register_filterset
class FlowFilterSet(PrimaryModelFilterSet):
    conduit_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Conduit.objects.all(),
        distinct=False,
        label=_('Conduit (ID)'),
    )
    has_conduit = django_filters.BooleanFilter(
        field_name='conduit', lookup_expr='isnull', exclude=True, label=_('Has a conduit'),
    )
    source_zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Zone.objects.all(),
        distinct=False,
        label=_('Source zone (ID)'),
    )
    destination_zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Zone.objects.all(),
        distinct=False,
        label=_('Destination zone (ID)'),
    )
    zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Zone.objects.all(),
        method='filter_zone',
        label=_('Zone (ID), either end'),
    )
    site_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Site.objects.all(),
        method='filter_site',
        label=_('Site (ID) of either zone'),
    )
    protocol = django_filters.MultipleChoiceFilter(choices=FlowProtocolChoices, distinct=False)
    port = django_filters.NumberFilter(method='filter_port', label=_('Port'))
    access = django_filters.MultipleChoiceFilter(
        choices=AccessChoices, method='filter_access', label=_('Access (any of)'),
    )
    modifying = django_filters.BooleanFilter(method='filter_modifying', label=_('Writes, controls or programs'))
    connection = django_filters.MultipleChoiceFilter(choices=ConnectionChoices, distinct=False)
    broker_zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Zone.objects.all(),
        distinct=False,
        label=_('Broker zone (ID)'),
    )
    outbound_only = django_filters.BooleanFilter(
        method='filter_outbound_only', label=_('No inbound connection into the destination zone'),
    )
    topics = django_filters.CharFilter(method='filter_topics', label=_('Topic (contains)'))
    allowed = django_filters.MultipleChoiceFilter(choices=FlowAllowedChoices, distinct=False)
    remote_access = django_filters.BooleanFilter()
    decided_by_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Contact.objects.all(),
        distinct=False,
        label=_('Decided by (ID)'),
    )
    expired = django_filters.BooleanFilter(method='filter_expired', label=_('Allowed, but expired'))
    review_due = django_filters.BooleanFilter(method='filter_review_due', label=_('Review due'))
    stale = django_filters.BooleanFilter(method='filter_stale', label=_('Not seen recently'))
    undecided_into_control = django_filters.BooleanFilter(
        method='filter_undecided_into_control',
        label=_('Undecided, into a control zone, and changes it, is remote access or comes from outside'),
    )
    outside_into_control = django_filters.BooleanFilter(
        method='filter_outside_into_control', label=_('Allowed straight from outside into a control zone'),
    )
    hop_device_id = django_filters.ModelMultipleChoiceFilter(
        field_name='hops__device',
        queryset=Device.objects.all(),
        label=_('Runs through device (ID)'),
    )
    hop_virtual_machine_id = django_filters.ModelMultipleChoiceFilter(
        field_name='hops__virtual_machine',
        queryset=VirtualMachine.objects.all(),
        label=_('Runs through virtual machine (ID)'),
    )
    hop_tunnel_id = django_filters.ModelMultipleChoiceFilter(
        field_name='hops__tunnel',
        queryset=Tunnel.objects.all(),
        label=_('Runs through tunnel (ID)'),
    )

    class Meta:
        model = Flow
        fields = ('id', 'name', 'decided_on', 'review_by', 'expires', 'first_seen', 'last_seen', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.annotate(_topics=_topics_text()).filter(
            Q(name__icontains=value) |
            Q(evidence__icontains=value) |
            Q(description__icontains=value) |
            Q(comments__icontains=value) |
            Q(_topics__icontains=value)
        )

    def filter_zone(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(Q(source_zone__in=value) | Q(destination_zone__in=value) | Q(broker_zone__in=value))

    def filter_site(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(Q(source_zone__site__in=value) | Q(destination_zone__site__in=value))

    def filter_outbound_only(self, queryset, name, value):
        if value is None:
            return queryset
        q = Q(connection__in=ConnectionChoices.OUTBOUND_ONLY)
        return queryset.filter(q) if value else queryset.exclude(q)

    def filter_topics(self, queryset, name, value):
        value = value.strip()
        if not value:
            return queryset
        return queryset.annotate(_topics=_topics_text()).filter(_topics__icontains=value)

    def filter_port(self, queryset, name, value):
        if value is None:
            return queryset
        return queryset.filter(port_mappings_q('port_mappings', value))

    def filter_access(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(access__overlap=list(value))

    def filter_modifying(self, queryset, name, value):
        if value is None:
            return queryset
        q = Q(access__overlap=list(AccessChoices.MODIFYING))
        return queryset.filter(q) if value else queryset.exclude(q)

    def filter_expired(self, queryset, name, value):
        if value is None:
            return queryset
        q = Q(allowed=FlowAllowedChoices.YES, expires__lt=timezone.localdate())
        return queryset.filter(q) if value else queryset.exclude(q)

    def filter_review_due(self, queryset, name, value):
        if value is None:
            return queryset
        q = Q(review_by__lte=timezone.localdate())
        return queryset.filter(q) if value else queryset.exclude(q)

    def filter_stale(self, queryset, name, value):
        if value is None:
            return queryset
        return staleness.filter_stale(queryset, stale=value)

    def filter_undecided_into_control(self, queryset, name, value):
        if value is None:
            return queryset
        q = exposure.undecided_into_control()
        return queryset.filter(q) if value else queryset.exclude(q)

    def filter_outside_into_control(self, queryset, name, value):
        if value is None:
            return queryset
        q = exposure.outside_into_control()
        return queryset.filter(q) if value else queryset.exclude(q)


@register_filterset
class FlowHopFilterSet(PrimaryModelFilterSet):
    flow_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Flow.objects.all(),
        distinct=False,
        label=_('Flow (ID)'),
    )
    device_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Device.objects.all(),
        distinct=False,
        label=_('Device (ID)'),
    )
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VirtualMachine.objects.all(),
        distinct=False,
        label=_('Virtual machine (ID)'),
    )
    tunnel_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Tunnel.objects.all(),
        distinct=False,
        label=_('Tunnel (ID)'),
    )

    class Meta:
        model = FlowHop
        fields = ('id', 'position', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(flow__name__icontains=value) |
            Q(device__name__icontains=value) |
            Q(virtual_machine__name__icontains=value) |
            Q(tunnel__name__icontains=value) |
            Q(description__icontains=value)
        )


@register_filterset
class RiskAssessmentFilterSet(PrimaryModelFilterSet):
    zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Zone.objects.all(),
        distinct=False,
        label=_('Zone (ID)'),
    )
    conduit_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Conduit.objects.all(),
        distinct=False,
        label=_('Conduit (ID)'),
    )
    site_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Site.objects.all(),
        method='filter_site',
        label=_('Site (ID) of the zone or conduit'),
    )
    kind = django_filters.MultipleChoiceFilter(choices=RiskAssessmentKindChoices, distinct=False)
    status = django_filters.MultipleChoiceFilter(choices=RiskAssessmentStatusChoices, distinct=False)
    unmitigated_risk = django_filters.MultipleChoiceFilter(choices=RiskLevelChoices, distinct=False)
    residual_risk = django_filters.MultipleChoiceFilter(choices=RiskLevelChoices, distinct=False)
    tolerable_risk = django_filters.MultipleChoiceFilter(choices=RiskLevelChoices, distinct=False)
    residual_above_tolerable = django_filters.BooleanFilter(
        method='filter_residual_above_tolerable', label=_('Residual risk above tolerable'),
    )
    review_due = django_filters.BooleanFilter(method='filter_review_due', label=_('Review due'))
    risk_accepted = django_filters.BooleanFilter(
        method='filter_risk_accepted', label=_('Residual risk above tolerable, accepted'),
    )
    assessed_by_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Contact.objects.all(),
        distinct=False,
        label=_('Assessed by (ID)'),
    )
    approved_by_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Contact.objects.all(),
        distinct=False,
        label=_('Approved by (ID)'),
    )
    risk_accepted_by_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Contact.objects.all(),
        distinct=False,
        label=_('Risk accepted by (ID)'),
    )

    class Meta:
        model = RiskAssessment
        fields = ('id', 'assessed_on', 'approved_on', 'next_review', 'method', 'description',
                  'unmitigated_likelihood', 'unmitigated_impact', 'residual_likelihood', 'residual_impact',
                  'risk_accepted_on', 'risk_accepted_until')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(zone__name__icontains=value) |
            Q(conduit__name__icontains=value) |
            Q(method__icontains=value) |
            Q(threats__icontains=value) |
            Q(vulnerabilities__icontains=value) |
            Q(consequences__icontains=value) |
            Q(countermeasures__icontains=value) |
            Q(description__icontains=value)
        )

    def filter_site(self, queryset, name, value):
        if not value:
            return queryset
        q = Q(zone__site__in=value) | Q(conduit__site__in=value) | Q(conduit__zones__site__in=value)
        return queryset.filter(q).distinct()

    def filter_risk_accepted(self, queryset, name, value):
        """Above tolerable with an acceptance that is complete and has not ended (as RiskAssessment.risk_accepted)."""
        if value is None:
            return queryset
        levels = RiskLevelChoices.values()
        above = Q()
        for i, tolerable in enumerate(levels):
            above |= Q(tolerable_risk=tolerable, residual_risk__in=levels[i + 1:])
        q = above & Q(risk_accepted_by__isnull=False, risk_accepted_on__isnull=False) & ~Q(risk_acceptance='') & (
            Q(risk_accepted_until__isnull=True) | Q(risk_accepted_until__gte=timezone.localdate()))
        return queryset.filter(q) if value else queryset.exclude(q)

    def filter_residual_above_tolerable(self, queryset, name, value):
        if value is None:
            return queryset
        levels = RiskLevelChoices.values()
        q = Q()
        for i, tolerable in enumerate(levels):
            q |= Q(tolerable_risk=tolerable, residual_risk__in=levels[i + 1:])
        return queryset.filter(q) if value else queryset.exclude(q)

    def filter_review_due(self, queryset, name, value):
        if value is None:
            return queryset
        q = Q(next_review__lte=timezone.localdate())
        return queryset.filter(q) if value else queryset.exclude(q)


@register_filterset
class FieldbusFilterSet(PrimaryModelFilterSet):
    site_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Site.objects.all(),
        distinct=False,
        label=_('Site (ID)'),
    )
    zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Zone.objects.all(),
        distinct=False,
        label=_('Zone (ID)'),
    )
    gateway_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Device.objects.all(),
        distinct=False,
        label=_('Gateway (ID)'),
    )
    medium = django_filters.MultipleChoiceFilter(choices=FieldbusMediumChoices, distinct=False)
    protocol = django_filters.MultipleChoiceFilter(choices=IndustrialProtocolChoices, distinct=False)

    class Meta:
        model = Fieldbus
        fields = ('id', 'name', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value) |
            Q(description__icontains=value) |
            Q(comments__icontains=value)
        )


@register_filterset
class IndustrialServiceFilterSet(PrimaryModelFilterSet):
    device_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Device.objects.all(),
        distinct=False,
        label=_('Device (ID)'),
    )
    device = django_filters.ModelMultipleChoiceFilter(
        field_name='device__name',
        queryset=Device.objects.all(),
        distinct=False,
        to_field_name='name',
        label=_('Device (name)'),
    )
    virtual_machine_id = django_filters.ModelMultipleChoiceFilter(
        queryset=VirtualMachine.objects.all(),
        distinct=False,
        label=_('Virtual machine (ID)'),
    )
    service_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Service.objects.all(),
        distinct=False,
        label=_('Application service (ID)'),
    )
    fieldbus_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Fieldbus.objects.all(),
        distinct=False,
        label=_('Fieldbus (ID)'),
    )
    site_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Site.objects.all(),
        method='filter_site',
        label=_('Site (ID) of the device or VM'),
    )
    zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Zone.objects.all(),
        method='filter_zone',
        label=_('Zone (ID) of the device or VM'),
    )
    protocol = django_filters.MultipleChoiceFilter(choices=IndustrialProtocolChoices, distinct=False)
    role = django_filters.MultipleChoiceFilter(choices=ServiceRoleChoices, distinct=False)
    port = django_filters.NumberFilter(method='filter_port', label=_('Port'))

    class Meta:
        model = IndustrialService
        fields = ('id', 'address', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(device__name__icontains=value) |
            Q(virtual_machine__name__icontains=value) |
            Q(address__icontains=value) |
            Q(description__icontains=value) |
            Q(evidence__icontains=value)
        )

    def filter_port(self, queryset, name, value):
        if value is None:
            return queryset
        return queryset.filter(port_mappings_q('service__port_mappings', value))

    def filter_site(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(Q(device__site__in=value) | Q(virtual_machine__site__in=value))

    def filter_zone(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(
            Q(device__ot_zones__in=value) | Q(virtual_machine__ot_zones__in=value)
        ).distinct()


@register_filterset
class SystemRequirementFilterSet(PrimaryModelFilterSet):
    edition = django_filters.MultipleChoiceFilter(choices=RequirementEditionChoices, distinct=False)
    foundational_requirement = django_filters.MultipleChoiceFilter(
        choices=FoundationalRequirementChoices, distinct=False,
    )
    security_level = django_filters.MultipleChoiceFilter(
        choices=[(n, str(n)) for n in range(1, 5)], distinct=False, label=_('Applies from SL'),
    )
    parent_id = django_filters.ModelMultipleChoiceFilter(
        queryset=SystemRequirement.objects.all(),
        distinct=False,
        label=_('Requirement (ID) of an enhancement'),
    )
    is_enhancement = django_filters.BooleanFilter(
        field_name='parent', lookup_expr='isnull', exclude=True, label=_('Is an enhancement'),
    )
    has_wording = django_filters.BooleanFilter(method='filter_has_wording', label=_('Wording loaded'))

    class Meta:
        model = SystemRequirement
        fields = ('id', 'identifier', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(identifier__icontains=value) |
            Q(wording__icontains=value) |
            Q(description__icontains=value)
        )

    def filter_has_wording(self, queryset, name, value):
        if value is None:
            return queryset
        return queryset.exclude(wording='') if value else queryset.filter(wording='')


@register_filterset
class RequirementStatusFilterSet(PrimaryModelFilterSet):
    zone_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Zone.objects.all(),
        distinct=False,
        label=_('Zone (ID)'),
    )
    conduit_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Conduit.objects.all(),
        distinct=False,
        label=_('Conduit (ID)'),
    )
    site_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Site.objects.all(),
        method='filter_site',
        label=_('Site (ID) of the zone or conduit'),
    )
    requirement_id = django_filters.ModelMultipleChoiceFilter(
        queryset=SystemRequirement.objects.all(),
        distinct=False,
        label=_('Requirement (ID)'),
    )
    foundational_requirement = django_filters.MultipleChoiceFilter(
        field_name='requirement__foundational_requirement', choices=FoundationalRequirementChoices, distinct=False,
    )
    status = django_filters.MultipleChoiceFilter(choices=RequirementStatusChoices, distinct=False)
    risk_assessment_id = django_filters.ModelMultipleChoiceFilter(
        queryset=RiskAssessment.objects.all(),
        distinct=False,
        label=_('Risk assessment (ID)'),
    )
    assessed_by_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Contact.objects.all(),
        distinct=False,
        label=_('Assessed by (ID)'),
    )

    class Meta:
        model = RequirementStatus
        fields = ('id', 'assessed_on', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(zone__name__icontains=value) |
            Q(conduit__name__icontains=value) |
            Q(requirement__identifier__icontains=value) |
            Q(countermeasure__icontains=value) |
            Q(evidence__icontains=value) |
            Q(description__icontains=value)
        )

    def filter_site(self, queryset, name, value):
        if not value:
            return queryset
        q = Q(zone__site__in=value) | Q(conduit__site__in=value) | Q(conduit__zones__site__in=value)
        return queryset.filter(q).distinct()


@register_filterset
class RiskScenarioFilterSet(PrimaryModelFilterSet):
    assessment_id = django_filters.ModelMultipleChoiceFilter(
        queryset=RiskAssessment.objects.all(),
        distinct=False,
        label=_('Risk assessment (ID)'),
    )
    zone_id = django_filters.ModelMultipleChoiceFilter(
        field_name='assessment__zone',
        queryset=Zone.objects.all(),
        distinct=False,
        label=_('Zone (ID) of the assessment'),
    )
    conduit_id = django_filters.ModelMultipleChoiceFilter(
        field_name='assessment__conduit',
        queryset=Conduit.objects.all(),
        distinct=False,
        label=_('Conduit (ID) of the assessment'),
    )
    site_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Site.objects.all(),
        method='filter_site',
        label=_('Site (ID) of the zone or conduit'),
    )
    threat_source = django_filters.MultipleChoiceFilter(choices=ThreatSourceChoices, distinct=False)
    entry_flow_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Flow.objects.all(),
        distinct=False,
        label=_('Entry flow (ID)'),
    )
    entry_conduit_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Conduit.objects.all(),
        distinct=False,
        label=_('Entry conduit (ID)'),
    )
    device_id = django_filters.ModelMultipleChoiceFilter(
        field_name='targets',
        queryset=Device.objects.all(),
        label=_('Target asset (ID)'),
    )
    requirement_status_id = django_filters.ModelMultipleChoiceFilter(
        field_name='requirement_statuses',
        queryset=RequirementStatus.objects.all(),
        label=_('Requirement status (ID)'),
    )
    remote_access = django_filters.BooleanFilter(
        field_name='entry_flow__remote_access', label=_('Comes in by remote access'),
    )
    unmitigated_risk = django_filters.MultipleChoiceFilter(choices=RiskLevelChoices, distinct=False)
    residual_risk = django_filters.MultipleChoiceFilter(choices=RiskLevelChoices, distinct=False)
    residual_above_tolerable = django_filters.BooleanFilter(
        method='filter_residual_above_tolerable', label=_('Residual risk above the tolerable risk of the assessment'),
    )

    class Meta:
        model = RiskScenario
        fields = ('id', 'name', 'description', 'unmitigated_likelihood', 'unmitigated_impact', 'residual_likelihood',
                  'residual_impact')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(name__icontains=value) |
            Q(vulnerability__icontains=value) |
            Q(consequence__icontains=value) |
            Q(countermeasures__icontains=value) |
            Q(description__icontains=value)
        )

    def filter_site(self, queryset, name, value):
        if not value:
            return queryset
        q = Q(assessment__zone__site__in=value) | Q(assessment__conduit__site__in=value) | \
            Q(assessment__conduit__zones__site__in=value)
        return queryset.filter(q).distinct()

    def filter_residual_above_tolerable(self, queryset, name, value):
        if value is None:
            return queryset
        levels = RiskLevelChoices.values()
        q = Q()
        for i, tolerable in enumerate(levels):
            q |= Q(assessment__tolerable_risk=tolerable, residual_risk__in=levels[i + 1:])
        return queryset.filter(q) if value else queryset.exclude(q)


@register_filterset
class AdvisoryFilterSet(PrimaryModelFilterSet):
    cve = django_filters.CharFilter(method='filter_cve', label=_('CVE'))
    cvss_score__gte = django_filters.NumberFilter(field_name='cvss_score', lookup_expr='gte', label=_('CVSS at least'))
    match_status = django_filters.MultipleChoiceFilter(
        field_name='matches__status', choices=AdvisoryMatchStatusChoices, distinct=True,
        label=_('Has a match with this status'),
    )
    device_id = django_filters.ModelMultipleChoiceFilter(
        field_name='matches__device', queryset=Device.objects.all(), distinct=True, label=_('Matches device (ID)'),
    )
    zone_id = django_filters.ModelMultipleChoiceFilter(
        field_name='matches__device__ot_zones', queryset=Zone.objects.all(), distinct=True,
        label=_('Matches a device in zone (ID)'),
    )

    class Meta:
        model = Advisory
        fields = ('id', 'identifier', 'title', 'publisher', 'version', 'published', 'updated', 'cvss_score',
                  'severity', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(identifier__icontains=value) |
            Q(title__icontains=value) |
            Q(publisher__icontains=value) |
            Q(cves__contains=[value.strip().upper()]) |
            Q(description__icontains=value)
        )

    def filter_cve(self, queryset, name, value):
        return queryset.filter(cves__contains=[value.strip().upper()]) if value.strip() else queryset


@register_filterset
class AdvisoryMatchFilterSet(PrimaryModelFilterSet):
    advisory_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Advisory.objects.all(), distinct=False, label=_('Advisory (ID)'),
    )
    device_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Device.objects.all(), distinct=False, label=_('Device (ID)'),
    )
    module_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Module.objects.all(), distinct=False, label=_('Module (ID)'),
    )
    site_id = django_filters.ModelMultipleChoiceFilter(
        field_name='device__site', queryset=Site.objects.all(), distinct=False, label=_('Site (ID)'),
    )
    zone_id = django_filters.ModelMultipleChoiceFilter(
        field_name='device__ot_zones', queryset=Zone.objects.all(), distinct=True, label=_('Zone (ID) of the device'),
    )
    manufacturer_id = django_filters.ModelMultipleChoiceFilter(
        method='filter_manufacturer', queryset=Manufacturer.objects.all(), label=_('Manufacturer (ID)'),
    )
    status = django_filters.MultipleChoiceFilter(choices=AdvisoryMatchStatusChoices, distinct=False)
    matched_on = django_filters.MultipleChoiceFilter(choices=AdvisoryMatchedOnChoices, distinct=False)
    is_open = django_filters.BooleanFilter(method='filter_is_open', label=_('Affected or needs review'))
    is_decided = django_filters.BooleanFilter(
        field_name='decided_on', lookup_expr='isnull', exclude=True, label=_('Decided by a person'),
    )
    decided_by_id = django_filters.ModelMultipleChoiceFilter(
        queryset=Contact.objects.all(), distinct=False, label=_('Decided by (ID)'),
    )

    class Meta:
        model = AdvisoryMatch
        fields = ('id', 'firmware_version', 'decided_on', 'description')

    def search(self, queryset, name, value):
        if not value.strip():
            return queryset
        return queryset.filter(
            Q(advisory__identifier__icontains=value) |
            Q(advisory__title__icontains=value) |
            Q(device__name__icontains=value) |
            Q(products__icontains=value) |
            Q(evidence__icontains=value) |
            Q(description__icontains=value)
        )

    def filter_manufacturer(self, queryset, name, value):
        if not value:
            return queryset
        return queryset.filter(
            Q(module__isnull=True, device__device_type__manufacturer__in=value) |
            Q(module__module_type__manufacturer__in=value)
        )

    def filter_is_open(self, queryset, name, value):
        if value is None:
            return queryset
        q = Q(status__in=AdvisoryMatchStatusChoices.OPEN)
        return queryset.filter(q) if value else queryset.exclude(q)
