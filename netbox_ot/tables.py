import django_tables2 as tables
from django.utils.translation import gettext_lazy as _

from netbox.tables import PrimaryModelTable, columns
from tenancy.tables import TenancyColumnsMixin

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
    'AdvisoryMatchTable', 'AdvisoryTable', 'ConduitTable', 'FieldbusTable', 'FlowHopTable', 'FlowTable',
    'IndustrialServiceTable', 'RequirementStatusTable', 'RiskAssessmentTable', 'RiskScenarioTable',
    'SystemRequirementTable', 'ZoneTable',
)

ACCESS_BADGES = """
{% for value, label, color in record.get_access_display %}{% badge label bg_color=color %} {% endfor %}
"""
HOPS = """
{% for hop in record.hops.all %}{{ hop.hop|linkify }}{% if not forloop.last %} &rarr; {% endif %}
{% empty %}{{ ''|placeholder }}{% endfor %}
"""
VERDICT = """{% load i18n %}
{% badge record.get_allowed_display bg_color=record.get_allowed_color %}
{% if record.is_expired %}<span class="badge text-bg-danger">{% trans "expired" %}</span>{% endif %}
{% if record.is_review_due %}<span class="badge text-bg-warning">{% trans "review due" %}</span>{% endif %}
"""


class ZoneTable(TenancyColumnsMixin, PrimaryModelTable):
    name = tables.Column(verbose_name=_('Name'), linkify=True)
    site = tables.Column(verbose_name=_('Site'), linkify=True)
    zone_type = columns.ChoiceFieldColumn(verbose_name=_('Type'))
    purdue_level = columns.ChoiceFieldColumn(verbose_name=_('Purdue level'))
    parent = tables.Column(verbose_name=_('Parent'), linkify=True)
    sl_target = tables.Column(verbose_name=_('SL-T'), accessor=tables.A('sl_target_display'), order_by=('sl_target',))
    sl_achieved = tables.Column(verbose_name=_('SL-A'), accessor=tables.A('sl_achieved_display'),
                                order_by=('sl_achieved',))
    accountable = tables.Column(verbose_name=_('Accountable'), linkify=True)
    wireless = columns.BooleanColumn(verbose_name=_('Wireless'))
    temporary_devices = columns.BooleanColumn(verbose_name=_('Temporary devices'))
    device_count = tables.Column(verbose_name=_('Device count'))
    flow_count = tables.Column(verbose_name=_('Flows'))
    conduits = columns.ManyToManyColumn(verbose_name=_('Conduits'), linkify_item=True)
    devices = columns.ManyToManyColumn(verbose_name=_('Devices'), linkify_item=True)
    virtual_machines = columns.ManyToManyColumn(verbose_name=_('Virtual machines'), linkify_item=True)
    prefixes = columns.ManyToManyColumn(verbose_name=_('Prefixes'), linkify_item=True)
    tags = columns.TagColumn(url_name='plugins:netbox_ot:zone_list')

    class Meta(PrimaryModelTable.Meta):
        model = Zone
        fields = (
            'pk', 'id', 'name', 'slug', 'site', 'zone_type', 'purdue_level', 'parent', 'sl_target', 'sl_achieved',
            'accountable', 'wireless', 'temporary_devices', 'device_count', 'flow_count', 'conduits', 'devices',
            'virtual_machines', 'prefixes', 'tenant', 'tenant_group', 'description', 'comments', 'tags', 'created',
            'last_updated',
        )
        default_columns = (
            'pk', 'name', 'site', 'zone_type', 'purdue_level', 'sl_target', 'sl_achieved', 'accountable',
            'device_count', 'flow_count', 'prefixes',
        )


class ConduitTable(PrimaryModelTable):
    name = tables.Column(verbose_name=_('Name'), linkify=True)
    site = tables.Column(verbose_name=_('Site'), linkify=True)
    zones = columns.ManyToManyColumn(verbose_name=_('Zones'), linkify_item=True)
    sl_target = tables.Column(verbose_name=_('SL-T'), accessor=tables.A('sl_target_display'), order_by=('sl_target',))
    sl_achieved = tables.Column(verbose_name=_('SL-A'), accessor=tables.A('sl_achieved_display'),
                                order_by=('sl_achieved',))
    accountable = tables.Column(verbose_name=_('Accountable'), linkify=True)
    enforcing_devices = columns.ManyToManyColumn(verbose_name=_('Enforcing devices'), linkify_item=True)
    enforcing_virtual_machines = columns.ManyToManyColumn(verbose_name=_('Enforcing VMs'), linkify_item=True)
    flow_count = tables.Column(verbose_name=_('Flows'))
    tags = columns.TagColumn(url_name='plugins:netbox_ot:conduit_list')

    class Meta(PrimaryModelTable.Meta):
        model = Conduit
        fields = (
            'pk', 'id', 'name', 'site', 'zones', 'sl_target', 'sl_achieved', 'accountable', 'enforcing_devices',
            'enforcing_virtual_machines', 'flow_count', 'description', 'comments', 'tags', 'created',
            'last_updated',
        )
        default_columns = (
            'pk', 'name', 'site', 'zones', 'sl_target', 'sl_achieved', 'enforcing_devices', 'flow_count',
        )


class FlowTable(PrimaryModelTable):
    name = tables.Column(verbose_name=_('Name'), linkify=True)
    conduit = tables.Column(verbose_name=_('Conduit'), linkify=True)
    source_zone = tables.Column(verbose_name=_('From zone'), linkify=True)
    destination_zone = tables.Column(verbose_name=_('To zone'), linkify=True)
    protocol = columns.ChoiceFieldColumn(verbose_name=_('Protocol'))
    connection = columns.ChoiceFieldColumn(verbose_name=_('Connection'))
    broker_zone = tables.Column(verbose_name=_('Broker zone'), linkify=True)
    topics = columns.ArrayColumn(verbose_name=_('Topics'), orderable=False)
    ports = tables.Column(verbose_name=_('Ports'), accessor=tables.A('ports_short'), orderable=False)
    access = columns.TemplateColumn(verbose_name=_('Access'), template_code=ACCESS_BADGES, orderable=False)
    remote_access = columns.BooleanColumn(verbose_name=_('Remote access'))
    hops = columns.TemplateColumn(verbose_name=_('Through'), template_code=HOPS, orderable=False)
    allowed = columns.TemplateColumn(verbose_name=_('Allowed'), template_code=VERDICT, order_by=('allowed',))
    decided_by = tables.Column(verbose_name=_('Decided by'), linkify=True)
    decided_on = columns.DateColumn(verbose_name=_('Decided on'))
    review_by = columns.DateColumn(verbose_name=_('Review by'))
    expires = columns.DateColumn(verbose_name=_('Expires'))
    first_seen = columns.DateTimeColumn(verbose_name=_('First seen'))
    last_seen = columns.DateTimeColumn(verbose_name=_('Last seen'))
    tags = columns.TagColumn(url_name='plugins:netbox_ot:flow_list')

    class Meta(PrimaryModelTable.Meta):
        model = Flow
        fields = (
            'pk', 'id', 'name', 'conduit', 'source_zone', 'destination_zone', 'connection', 'broker_zone', 'topics',
            'protocol', 'ports', 'access', 'remote_access', 'hops', 'allowed', 'decided_by', 'decided_on', 'review_by',
            'expires', 'first_seen', 'last_seen', 'evidence', 'description', 'comments', 'tags', 'created',
            'last_updated',
        )
        default_columns = (
            'pk', 'name', 'source_zone', 'destination_zone', 'protocol', 'ports', 'access', 'remote_access', 'hops',
            'allowed', 'last_seen',
        )


class FlowHopTable(PrimaryModelTable):
    flow = tables.Column(verbose_name=_('Flow'), linkify=True)
    position = tables.Column(verbose_name=_('Position'), linkify=True)
    hop = tables.Column(verbose_name=_('Runs through'), linkify=True, orderable=False)
    tags = columns.TagColumn(url_name='plugins:netbox_ot:flowhop_list')

    class Meta(PrimaryModelTable.Meta):
        model = FlowHop
        fields = ('pk', 'id', 'flow', 'position', 'hop', 'description', 'comments', 'tags', 'created', 'last_updated')
        default_columns = ('pk', 'flow', 'position', 'hop', 'description')


class FieldbusTable(PrimaryModelTable):
    name = tables.Column(verbose_name=_('Name'), linkify=True)
    site = tables.Column(verbose_name=_('Site'), linkify=True)
    zone = tables.Column(verbose_name=_('Zone'), linkify=True)
    medium = columns.ChoiceFieldColumn(verbose_name=_('Medium'))
    protocol = columns.ChoiceFieldColumn(verbose_name=_('Protocol'))
    gateway = tables.Column(verbose_name=_('Gateway'), linkify=True)
    service_count = tables.Column(verbose_name=_('Services'))
    tags = columns.TagColumn(url_name='plugins:netbox_ot:fieldbus_list')

    class Meta(PrimaryModelTable.Meta):
        model = Fieldbus
        fields = (
            'pk', 'id', 'name', 'site', 'zone', 'medium', 'protocol', 'gateway', 'service_count', 'description',
            'comments', 'tags', 'created', 'last_updated',
        )
        default_columns = (
            'pk', 'name', 'site', 'zone', 'medium', 'protocol', 'gateway', 'service_count',
        )


class IndustrialServiceTable(PrimaryModelTable):
    id = tables.Column(verbose_name=_('ID'), linkify=True)
    parent = tables.Column(verbose_name=_('Device / VM'), linkify=True, order_by=('device__name',
                                                                               'virtual_machine__name'))
    protocol = columns.ChoiceFieldColumn(verbose_name=_('Protocol'), linkify=True)
    role = columns.ChoiceFieldColumn(verbose_name=_('Role'))
    service = tables.Column(verbose_name=_('Application service'), linkify=True)
    ports = tables.Column(verbose_name=_('Ports'), accessor=tables.A('ports_display'), orderable=False)
    fieldbus = tables.Column(verbose_name=_('Fieldbus'), linkify=True)
    tags = columns.TagColumn(url_name='plugins:netbox_ot:industrialservice_list')

    class Meta(PrimaryModelTable.Meta):
        model = IndustrialService
        fields = (
            'pk', 'id', 'parent', 'protocol', 'role', 'service', 'ports', 'fieldbus', 'address', 'evidence',
            'description', 'comments', 'tags', 'created', 'last_updated',
        )
        default_columns = ('pk', 'parent', 'protocol', 'role', 'service', 'ports', 'fieldbus', 'address')


class RiskAssessmentTable(PrimaryModelTable):
    id = tables.Column(verbose_name=_('ID'), linkify=True)
    # The first column opens the assessment itself ("Detailed 2026-11-14"); the zone or conduit has its own column
    assessment = tables.Column(verbose_name=_('Assessment'), accessor=tables.A('pk'), linkify=True,
                               order_by=('assessed_on', 'pk'))
    subject = tables.Column(verbose_name=_('Zone / conduit'), linkify=True, order_by=('zone__name', 'conduit__name'))
    kind = columns.ChoiceFieldColumn(verbose_name=_('Kind'))
    status = columns.ChoiceFieldColumn(verbose_name=_('Status'))
    assessed_on = columns.DateColumn(verbose_name=_('Assessed on'), linkify=True)
    assessed_by = tables.Column(verbose_name=_('Assessed by'), linkify=True)
    approved_by = tables.Column(verbose_name=_('Approved by'), linkify=True)
    approved_on = columns.DateColumn(verbose_name=_('Approved on'))
    next_review = columns.DateColumn(verbose_name=_('Next review'))
    unmitigated_risk = columns.ChoiceFieldColumn(verbose_name=_('Unmitigated'))
    residual_risk = columns.ChoiceFieldColumn(verbose_name=_('Residual'))
    tolerable_risk = columns.ChoiceFieldColumn(verbose_name=_('Tolerable'))
    sl_target = tables.Column(verbose_name=_('SL-T'), accessor=tables.A('sl_target_display'), order_by=('sl_target',))
    risk_accepted_by = tables.Column(verbose_name=_('Risk accepted by'), linkify=True)
    risk_accepted_until = columns.DateColumn(verbose_name=_('Accepted until'))
    current_step = tables.Column(verbose_name=_('Step'), orderable=False, empty_values=(),
                                 attrs={'td': {'class': 'text-nowrap'}})
    tags = columns.TagColumn(url_name='plugins:netbox_ot:riskassessment_list')

    def render_current_step(self, value):
        return value or '✓'

    def render_assessment(self, record):
        return f'{record.get_kind_display().split(" (")[0]} {record.assessed_on}'

    class Meta(PrimaryModelTable.Meta):
        model = RiskAssessment
        fields = (
            'pk', 'id', 'assessment', 'subject', 'kind', 'status', 'assessed_on', 'assessed_by', 'approved_by',
            'approved_on',
            'next_review', 'method', 'unmitigated_risk', 'residual_risk', 'tolerable_risk', 'current_step',
            'unmitigated_likelihood', 'unmitigated_impact', 'residual_likelihood', 'residual_impact', 'document',
            'sl_target', 'risk_accepted_by', 'risk_accepted_on', 'risk_accepted_until', 'description',
            'comments', 'tags', 'created', 'last_updated',
        )
        default_columns = (
            'pk', 'assessment', 'subject', 'status', 'approved_by', 'unmitigated_risk', 'residual_risk',
            'tolerable_risk', 'current_step', 'next_review',
        )


class RiskScenarioTable(PrimaryModelTable):
    name = tables.Column(verbose_name=_('Scenario'), linkify=True)
    assessment = tables.Column(verbose_name=_('Risk assessment'), linkify=True)
    threat_source = columns.ChoiceFieldColumn(verbose_name=_('Threat source'))
    entry_flow = tables.Column(verbose_name=_('Entry flow'), linkify=True)
    entry_conduit = tables.Column(verbose_name=_('Entry conduit'), linkify=True)
    targets = columns.ManyToManyColumn(verbose_name=_('Targets'), linkify_item=True)
    requirement_statuses = columns.ManyToManyColumn(verbose_name=_('Requirement statuses'), linkify_item=True)
    unmitigated_risk = columns.ChoiceFieldColumn(verbose_name=_('Unmitigated'))
    residual_risk = columns.ChoiceFieldColumn(verbose_name=_('Residual'))
    tags = columns.TagColumn(url_name='plugins:netbox_ot:riskscenario_list')

    class Meta(PrimaryModelTable.Meta):
        model = RiskScenario
        fields = (
            'pk', 'id', 'name', 'assessment', 'threat_source', 'entry_flow', 'entry_conduit', 'targets',
            'vulnerability', 'consequence', 'unmitigated_likelihood', 'unmitigated_impact', 'unmitigated_risk',
            'countermeasures', 'requirement_statuses', 'residual_likelihood', 'residual_impact', 'residual_risk',
            'description', 'comments', 'tags', 'created', 'last_updated',
        )
        default_columns = (
            'pk', 'name', 'assessment', 'threat_source', 'entry_flow', 'targets', 'unmitigated_risk',
            'residual_risk',
        )


class SystemRequirementTable(PrimaryModelTable):
    identifier = tables.Column(verbose_name=_('Identifier'), linkify=True)
    edition = columns.ChoiceFieldColumn(verbose_name=_('Edition'))
    foundational_requirement = columns.ChoiceFieldColumn(verbose_name=_('Foundational requirement'))
    parent = tables.Column(verbose_name=_('Requirement'), linkify=True)
    security_level = tables.Column(verbose_name=_('Applies from SL'))
    wording = tables.Column(verbose_name=_('Wording'))
    statuses = columns.LinkedCountColumn(
        verbose_name=_('Statuses'), viewname='plugins:netbox_ot:requirementstatus_list',
        url_params={'requirement_id': 'pk'}, accessor=tables.A('status_count'),
    )
    tags = columns.TagColumn(url_name='plugins:netbox_ot:systemrequirement_list')

    class Meta(PrimaryModelTable.Meta):
        model = SystemRequirement
        fields = (
            'pk', 'id', 'identifier', 'edition', 'foundational_requirement', 'parent', 'security_level', 'wording',
            'statuses', 'description', 'comments', 'tags', 'created', 'last_updated',
        )
        default_columns = ('pk', 'identifier', 'foundational_requirement', 'security_level', 'description')


class RequirementStatusTable(PrimaryModelTable):
    id = tables.Column(verbose_name=_('ID'), linkify=True)
    subject = tables.Column(verbose_name=_('Zone / conduit'), linkify=True, order_by=('zone__name', 'conduit__name'))
    requirement = tables.Column(verbose_name=_('Requirement'), linkify=True)
    foundational_requirement = columns.ChoiceFieldColumn(
        verbose_name=_('FR'), accessor=tables.A('requirement__foundational_requirement'),
        order_by=('requirement__foundational_requirement',),
    )
    security_level = tables.Column(
        verbose_name=_('Applies from SL'), accessor=tables.A('requirement__security_level'),
    )
    status = columns.ChoiceFieldColumn(verbose_name=_('Status'), linkify=True)
    risk_assessment = tables.Column(verbose_name=_('Risk assessment'), linkify=True)
    assessed_by = tables.Column(verbose_name=_('Assessed by'), linkify=True)
    assessed_on = columns.DateColumn(verbose_name=_('Assessed on'))
    tags = columns.TagColumn(url_name='plugins:netbox_ot:requirementstatus_list')

    class Meta(PrimaryModelTable.Meta):
        model = RequirementStatus
        fields = (
            'pk', 'id', 'subject', 'requirement', 'foundational_requirement', 'security_level', 'status',
            'countermeasure', 'evidence', 'risk_assessment', 'assessed_by', 'assessed_on', 'description', 'comments',
            'tags', 'created', 'last_updated',
        )
        default_columns = (
            'pk', 'subject', 'requirement', 'security_level', 'status', 'countermeasure', 'assessed_by',
            'assessed_on',
        )


ADVISORY_MATCH_COUNTS = """{% load i18n %}
{% if record.affected_count %}<span class="badge text-bg-red">{% blocktrans with n=record.affected_count %}{{ n }}
 affected{% endblocktrans %}</span>{% endif %}
{% if record.review_count %}<span class="badge text-bg-orange">{% blocktrans with n=record.review_count %}{{ n }}
 to review{% endblocktrans %}</span>{% endif %}
"""


class AdvisoryTable(PrimaryModelTable):
    identifier = tables.Column(verbose_name=_('Identifier'), linkify=True)
    title = tables.Column(verbose_name=_('Title'), linkify=True)
    publisher = tables.Column(verbose_name=_('Publisher'))
    published = columns.DateColumn(verbose_name=_('Published'))
    updated = columns.DateColumn(verbose_name=_('Updated'))
    cvss_score = tables.Column(verbose_name=_('CVSS'))
    cves = columns.ArrayColumn(verbose_name=_('CVEs'))
    link = tables.TemplateColumn(
        verbose_name=_('Link'),
        template_code='{% if value %}<a href="{{ value }}" rel="noopener noreferrer">{{ value }}</a>{% endif %}',
    )
    open_matches = columns.TemplateColumn(
        verbose_name=_('Open matches'), template_code=ADVISORY_MATCH_COUNTS, orderable=False,
    )
    matches = columns.LinkedCountColumn(
        verbose_name=_('Matches'), viewname='plugins:netbox_ot:advisorymatch_list',
        url_params={'advisory_id': 'pk'}, accessor=tables.A('match_count'),
    )
    tags = columns.TagColumn(url_name='plugins:netbox_ot:advisory_list')

    class Meta(PrimaryModelTable.Meta):
        model = Advisory
        fields = (
            'pk', 'id', 'identifier', 'title', 'publisher', 'version', 'published', 'updated', 'cvss_score',
            'severity', 'cves', 'link', 'source', 'open_matches', 'matches', 'description', 'comments', 'tags',
            'created', 'last_updated',
        )
        default_columns = ('pk', 'identifier', 'title', 'publisher', 'updated', 'cvss_score', 'open_matches')


class AdvisoryMatchTable(PrimaryModelTable):
    id = tables.Column(verbose_name=_('ID'), linkify=True)
    advisory = tables.Column(verbose_name=_('Advisory'), linkify=True)
    title = tables.Column(verbose_name=_('Title'), accessor=tables.A('advisory__title'))
    cvss_score = tables.Column(verbose_name=_('CVSS'), accessor=tables.A('advisory__cvss_score'))
    device = tables.Column(verbose_name=_('Device'), linkify=True)
    module = tables.Column(verbose_name=_('Module'), linkify=True)
    status = columns.ChoiceFieldColumn(verbose_name=_('Status'), linkify=True)
    matched_on = columns.ChoiceFieldColumn(verbose_name=_('Matched on'))
    firmware_version = tables.Column(verbose_name=_('Firmware'))
    decided_by = tables.Column(verbose_name=_('Decided by'), linkify=True)
    decided_on = columns.DateColumn(verbose_name=_('Decided on'))
    tags = columns.TagColumn(url_name='plugins:netbox_ot:advisorymatch_list')

    class Meta(PrimaryModelTable.Meta):
        model = AdvisoryMatch
        fields = (
            'pk', 'id', 'advisory', 'title', 'cvss_score', 'device', 'module', 'status', 'matched_on',
            'firmware_version', 'products', 'evidence', 'remediation', 'decided_by', 'decided_on',
            'description', 'comments', 'tags', 'created', 'last_updated',
        )
        default_columns = (
            'pk', 'advisory', 'title', 'cvss_score', 'device', 'module', 'status', 'matched_on', 'firmware_version',
            'decided_on',
        )
