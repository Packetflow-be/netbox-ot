"""
Matching CSAF security advisories to devices and modules, and keeping the matches (`manage.py ot_advisories`).

A product of an advisory is tied to an asset when
  - its vendor is the manufacturer of the asset's device type or module type (names compared without case,
    punctuation and legal form: "Siemens AG" = "Siemens"), and
  - one of its order numbers (`model_numbers`, `skus`; wildcards allowed) is the part number of that type.
The firmware version (custom field `ot_firmware_version` on the device or module) then decides whether the product's
version or range covers the asset.

The import never says *affected* when it is not sure. A product whose name equals the model of the type, without an
order number to confirm it, and an asset whose firmware version is unknown or cannot be compared with the range, are
*needs review*. Once a person decides a match (decided on is set), later imports keep that status.
"""
import datetime
import re
from collections import Counter
from dataclasses import dataclass, field
from decimal import Decimal

from django.db.models import Q
from django.utils.dateparse import parse_datetime

from . import csaf
from .choices import AdvisoryMatchedOnChoices, AdvisoryMatchStatusChoices
from .customfields import get_firmware_version

AFFECTED = AdvisoryMatchStatusChoices.AFFECTED
NEEDS_REVIEW = AdvisoryMatchStatusChoices.NEEDS_REVIEW
FIXED = AdvisoryMatchStatusChoices.FIXED
NOT_AFFECTED = AdvisoryMatchStatusChoices.NOT_AFFECTED
PART_NUMBER = AdvisoryMatchedOnChoices.PART_NUMBER
MODEL = AdvisoryMatchedOnChoices.MODEL

# Legal forms and filler words left out when comparing a vendor with a manufacturer
_LEGAL = {'ag', 'se', 'gmbh', 'mbh', 'co', 'kg', 'kgaa', 'inc', 'incorporated', 'ltd', 'limited', 'llc', 'corp',
          'corporation', 'company', 'sa', 'sas', 'nv', 'bv', 'plc', 'spa', 'srl', 'ab', 'oy', 'as', 'the', 'and'}


def normalise_vendor(name):
    """'Siemens AG' -> 'siemens'; 'Phoenix Contact GmbH & Co. KG' -> 'phoenixcontact'."""
    words = re.findall(r'[a-z0-9]+', (name or '').lower())
    return ''.join(w for w in words if w not in _LEGAL)


def normalise_name(name):
    return ' '.join(re.findall(r'[a-z0-9]+', (name or '').lower()))


@dataclass
class Result:
    """What the import concludes for one asset (a device, or a module of a device) and one advisory."""
    device: object
    module: object = None
    status: str = NEEDS_REVIEW
    matched_on: str = PART_NUMBER
    products: list = field(default_factory=list)
    firmware_version: str = ''
    evidence: list = field(default_factory=list)
    remediation: list = field(default_factory=list)

    @property
    def key(self):
        return self.device.pk, self.module.pk if self.module else None


def _product_line(product):
    spec = product.version_spec
    numbers = ', '.join(product.order_numbers)
    line = product.name or product.product
    if numbers and numbers not in line:
        line = f'{line} ({numbers})'
    if spec and spec not in line:
        line = f'{line}, {spec}'
    return line


def _status_words(statuses):
    return ', '.join(sorted(s.replace('-', ' ') for s in statuses)) or 'no status'


def _verdict(products, version):
    """
    (status, evidence lines) for an asset tied to `products` by its part number, running `version`.
    A product that covers the version decides by what the advisory says about it; affected wins over the rest.
    """
    found, evidence = Counter(), []
    for product in products:
        covers = csaf.version_matches(version, product)
        said = product.statuses
        where = _product_line(product)
        if covers is None:
            why = product.uncertain or ('no firmware version recorded' if not version else
                                        f'cannot compare firmware {version} with it')
            if said:
                found[NEEDS_REVIEW] += 1
                evidence.append(f'{where}: {_status_words(said)}; {why}')
            continue
        if not covers:
            evidence.append(f'{where}: {_status_words(said)}; firmware {version} is not in it')
            found['outside-' + ('affected' if csaf.AFFECTED in said else 'other')] += 1
            continue
        if csaf.AFFECTED in said:
            found[AFFECTED] += 1
        elif csaf.UNDER_INVESTIGATION in said:
            found[NEEDS_REVIEW] += 1
        elif csaf.FIXED in said:
            found[FIXED] += 1
        elif csaf.NOT_AFFECTED in said:
            found[NOT_AFFECTED] += 1
        else:
            continue
        evidence.append(f'{where}: {_status_words(said)}' + (f'; firmware {version} is in it' if version else ''))
    for status in (AFFECTED, NEEDS_REVIEW, FIXED, NOT_AFFECTED):
        if found[status]:
            return status, evidence
    if found['outside-affected']:
        # The asset is a product the advisory names, at a version outside every affected range
        return NOT_AFFECTED, evidence
    return NEEDS_REVIEW, evidence or ['the advisory names the product but says nothing about its versions']


def _vendor_products(advisory):
    """
    {normalised vendor: [Product]} of the products the advisory says something about (a product status); a product
    without a vendor branch counts under the publisher's name when the publisher is the vendor.
    """
    fallback = advisory.publisher if advisory.publisher_category == 'vendor' else ''
    by_vendor = {}
    for product in advisory.products.values():
        vendor = normalise_vendor(product.vendor or fallback)
        if vendor and product.statuses:
            by_vendor.setdefault(vendor, []).append(product)
    return by_vendor


def _tie(asset_type, products):
    """(matched_on, products) for a device type or module type, or (None, []) when nothing ties them."""
    part_number = getattr(asset_type, 'part_number', '') or ''
    if part_number:
        by_number = [p for p in products if any(
            csaf.order_number_matches(n, part_number, open_ended=p.open_ended) for n in p.order_numbers)]
        if by_number:
            return PART_NUMBER, by_number
    model = normalise_name(asset_type.model)
    if model:
        # A name only counts when no order number contradicts it: the product has none, or the type has no part
        # number to compare them with
        by_name = [p for p in products if (not p.order_numbers or not part_number) and (
            model in (normalise_name(p.product), normalise_name(p.name)) or
            normalise_name(p.name) == normalise_name(f'{p.vendor} {asset_type.model}'))]
        if by_name:
            return MODEL, by_name
    return None, []


def match(advisory, devices=None):
    """
    The `Result`s of a parsed advisory (csaf.Advisory) against the devices and modules in NetBox (all of them, or
    those of `devices`). Only assets whose manufacturer the advisory names are looked at.
    """
    from dcim.models import Device, Manufacturer, Module

    by_vendor = _vendor_products(advisory)
    if not by_vendor:
        return []
    makers = {}
    for maker in Manufacturer.objects.all():
        for name in (maker.name, maker.slug):
            if normalise_vendor(name) in by_vendor:
                makers[maker.pk] = by_vendor[normalise_vendor(name)]
                break
    if not makers:
        return []

    results = []
    device_qs = Device.objects.filter(device_type__manufacturer__in=makers).select_related('device_type')
    module_qs = Module.objects.filter(module_type__manufacturer__in=makers).select_related('module_type', 'device')
    if devices is not None:
        device_qs = device_qs.filter(pk__in=[d.pk for d in devices])
        module_qs = module_qs.filter(device__in=[d.pk for d in devices])
    remediations = advisory.remediations
    ties = {}
    for asset, asset_type, device, module in [
        *((d, d.device_type, d, None) for d in device_qs),
        *((m, m.module_type, m.device, m) for m in module_qs),
    ]:
        key = (asset_type._meta.model_name, asset_type.pk)
        if key not in ties:
            ties[key] = _tie(asset_type, makers[asset_type.manufacturer_id])
        matched_on, products = ties[key]
        if not products:
            continue
        version = get_firmware_version(asset)
        if matched_on == MODEL:
            status = NEEDS_REVIEW
            evidence = [f'{_product_line(p)}: {_status_words(p.statuses)}' for p in products]
            evidence.append(
                f'matched on the model name "{asset_type.model}" only: ' + (
                    'the advisory gives no order number for it' if asset_type.part_number else
                    f'{asset_type._meta.verbose_name} {asset_type} has no part number to compare'))
        else:
            status, evidence = _verdict(products, version)
        remediation = []
        for product in products:
            for line in remediations.get(product.product_id, []):
                if line not in remediation:
                    remediation.append(line)
        results.append(Result(
            device=device, module=module, status=status, matched_on=matched_on,
            products=[_product_line(p) for p in products], firmware_version=version, evidence=evidence,
            remediation=remediation,
        ))
    return results


#
# Storing advisories and their matches
#

def _datetime(text):
    if not text:
        return None
    try:
        value = parse_datetime(text)
    except ValueError:
        value = None
    if value is None:
        try:
            day = datetime.date.fromisoformat(text[:10])
        except ValueError:
            return None
        value = datetime.datetime(day.year, day.month, day.day)
    if value.tzinfo is None:
        value = value.replace(tzinfo=datetime.timezone.utc)
    return value


def advisory_fields(parsed, document, source):
    """The Advisory model's fields from a parsed CSAF document."""
    return {
        'title': parsed.title[:500],
        'version': parsed.version[:50],
        'published': _datetime(parsed.published),
        'updated': _datetime(parsed.updated),
        'cvss_score': None if parsed.cvss_score is None else Decimal(str(round(parsed.cvss_score, 1))),
        'severity': parsed.severity[:50],
        'cves': [c[:30] for c in parsed.cves],
        'link': parsed.url[:500],
        'source': str(source)[:500],
        'document': document,
    }


def sync_matches(advisory, results):
    """
    Bring an Advisory's matches in line with `results`. A match a person decided keeps its status (and stays when
    the asset no longer matches); the others follow the import. Returns counts.
    """
    from .models import AdvisoryMatch

    counts = Counter()
    existing = {(m.device_id, m.module_id): m for m in advisory.matches.all()}
    for result in results:
        values = {
            'status': result.status,
            'matched_on': result.matched_on,
            'products': '\n'.join(result.products),
            'firmware_version': result.firmware_version[:100],
            'evidence': '\n'.join(result.evidence),
            'remediation': '\n'.join(result.remediation),
        }
        match = existing.pop(result.key, None)
        if match is None:
            match = AdvisoryMatch(advisory=advisory, device=result.device, module=result.module, **values)
            match.full_clean()
            match.save(from_import=True)
            counts['created'] += 1
            counts[result.status] += 1
            continue
        if match.is_decided:
            values.pop('status')
            counts['kept'] += 1
            counts[match.status] += 1
        else:
            counts[result.status] += 1
        changed = {k: v for k, v in values.items() if getattr(match, k) != v}
        if changed:
            match.snapshot()
            for key, value in changed.items():
                setattr(match, key, value)
            match.save(from_import=True)
            counts['updated'] += 1
        elif not match.is_decided:
            counts['unchanged'] += 1
    for match in existing.values():
        if match.is_decided:
            counts['kept'] += 1
            counts['kept-unmatched'] += 1
        else:
            match.delete()
            counts['removed'] += 1
    return counts


def store(parsed, document, source, keep_unmatched=False):
    """
    Create or update the Advisory of a parsed CSAF document and its matches. An advisory that matches no asset is
    not stored (unless `keep_unmatched`), but one already stored is updated. Returns (advisory or None, action,
    match counts) with action 'created', 'updated', 'unchanged' or 'skipped'.
    """
    from .models import Advisory

    results = match(parsed)
    advisory = Advisory.objects.filter(publisher=parsed.publisher, identifier=parsed.identifier).first()
    if advisory is None and not results and not keep_unmatched:
        return None, 'skipped', Counter()
    values = advisory_fields(parsed, document, source)
    if advisory is None:
        advisory = Advisory(publisher=parsed.publisher[:200], identifier=parsed.identifier[:100], **values)
        advisory.full_clean()
        advisory.save()
        action = 'created'
    else:
        changed = {k: v for k, v in values.items() if k != 'source' and getattr(advisory, k) != v}
        if changed:
            advisory.snapshot()
            for key, value in values.items():
                setattr(advisory, key, value)
            advisory.full_clean()
            advisory.save()
            action = 'updated'
        else:
            action = 'unchanged'
    return advisory, action, sync_matches(advisory, results)


def rematch(advisory):
    """Match a stored Advisory again (after assets, part numbers or firmware versions changed)."""
    parsed = csaf.parse(advisory.document)
    return sync_matches(advisory, match(parsed))


def open_matches(devices, visible=None):
    """{device pk: [AdvisoryMatch]} of the affected and needs-review matches of `devices`."""
    from .models import AdvisoryMatch

    qs = AdvisoryMatch.objects.filter(device__in=devices, status__in=AdvisoryMatchStatusChoices.OPEN)
    if visible is not None:
        qs = visible(qs)
    result = {}
    for m in qs.select_related('advisory', 'module').order_by('-advisory__cvss_score', 'advisory__identifier'):
        result.setdefault(m.device_id, []).append(m)
    return result


def zone_filter(zones):
    """A Q for the matches of devices (and their modules) in `zones`."""
    return Q(device__ot_zones__in=zones)
