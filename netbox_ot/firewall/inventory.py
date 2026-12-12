"""
The zones and flows of a site as compare.py reads them: plain values, so the comparison itself needs no database.

  zones   every zone of the site, plus the zones at other sites its flows run to or from, with their prefixes
          in the VRF and the primary IPv4 addresses of their member devices and VMs
  flows   every flow that starts or ends at the site, with its connections (Flow.transport_legs), its ports
          (or the protocol's usual ports when none were observed), its verdict and whether it was observed
"""
from django.db.models import Q

from ..choices import FlowAllowedChoices, FlowProtocolChoices
from ..models import Flow, Zone
from ..rules import LAYER2
from .compare import ALLOWED, EXPIRED, NOT_ALLOWED, UNKNOWN, FlowInfo, ZoneInfo
from .model import AddressSet


def zone_info(zone, vrf=None):
    vrf_id = vrf.pk if vrf else None
    networks = [p.prefix for p in zone.prefixes.all() if p.vrf_id == vrf_id and p.prefix.version == 4]
    for asset in list(zone.devices.all()) + list(zone.virtual_machines.all()):
        ip = asset.primary_ip4
        if ip is not None and ip.vrf_id == vrf_id:
            networks.append(f'{ip.address.ip}/32')
    return ZoneInfo(name=zone.name, addresses=AddressSet.from_networks(networks), level=zone.purdue_level or '',
                    zone_type=zone.zone_type, obj=zone)


def site_flows(site):
    return Flow.objects.filter(Q(source_zone__site=site) | Q(destination_zone__site=site)).select_related(
        'source_zone__site', 'destination_zone__site', 'broker_zone__site', 'conduit').prefetch_related(
        'conduit__enforcing_devices', 'conduit__enforcing_virtual_machines',
    ).order_by('source_zone__name', 'destination_zone__name', 'name')


def site_zones(site, flows, vrf=None):
    """{name: ZoneInfo} of the site's zones and of the other sites' zones its flows touch."""
    ids = set(Zone.objects.filter(site=site).values_list('pk', flat=True))
    for flow in flows:
        ids.update(z for z in (flow.source_zone_id, flow.destination_zone_id, flow.broker_zone_id) if z)
    zones = Zone.objects.filter(pk__in=ids).select_related('site').prefetch_related(
        'prefixes', 'devices__primary_ip4', 'virtual_machines__primary_ip4')
    found = {}
    for zone in zones:
        info = zone_info(zone, vrf)
        if zone.site_id != site.pk and zone.site_id is not None:
            info.name = f'{zone.name} ({zone.site})'
        found[info.name] = info
    return found


def _zone_name(zone, site):
    return zone.name if zone.site_id in (site.pk, None) else f'{zone.name} ({zone.site})'


def verdict(flow):
    if flow.allowed == FlowAllowedChoices.YES:
        return EXPIRED if flow.is_expired else ALLOWED
    if flow.allowed == FlowAllowedChoices.NO:
        return NOT_ALLOWED
    return UNKNOWN


def flow_info(flow, site):
    mappings = list(flow.port_mappings) or list(FlowProtocolChoices.DEFAULT_PORT_MAPPINGS.get(flow.protocol, []))
    services = []
    for mapping in mappings:
        transport, _sep, port = mapping.partition('/')
        services.append((transport.lower(), int(port)))
    enforcers = []
    if flow.conduit:
        enforcers = list(flow.conduit.enforcing_devices.all()) + list(flow.conduit.enforcing_virtual_machines.all())
    return FlowInfo(
        label=f'flow {flow.pk} "{flow}"',
        legs=[(_zone_name(a, site), _zone_name(b, site)) for a, b in flow.transport_legs],
        services=services or [(None, None)],
        verdict=verdict(flow),
        observed=flow.last_seen is not None,
        layer2=flow.protocol in LAYER2,
        conduit=flow.conduit.name if flow.conduit else '',
        enforced_by=[e.name for e in enforcers],
        obj=flow,
    )


def load(site, vrf=None):
    """(zones, flows) of `site` for compare.compare()."""
    flows = list(site_flows(site))
    zones = site_zones(site, flows, vrf)
    return zones, [flow_info(flow, site) for flow in flows]
