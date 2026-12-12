"""
Reading CSAF security advisories (OASIS CSAF 2.0; the fields 2.1 renamed are read too) and version ranges in the
`vers` notation they use. Plain functions on parsed JSON: no database, no network.

What the matcher needs from a document is a flat list of products (`Product`): who makes it (the `vendor` branch),
what it is called, the order numbers that identify it (`product_identification_helper.model_numbers` and `skus`),
the version or version range it stands for, and what the advisory says about it (`product_status`: affected, fixed,
not affected, under investigation). Products come from the branch tree, from `full_product_names` and from
`relationships` (firmware *installed on* a piece of hardware: the order number of one, the version of the other).
"""
import re
from dataclasses import dataclass, field
from functools import cmp_to_key

# product_status keys of CSAF, grouped as the matcher reads them ("recommended" says nothing about being affected)
AFFECTED, FIXED, NOT_AFFECTED, UNDER_INVESTIGATION = 'affected', 'fixed', 'not-affected', 'under-investigation'
PRODUCT_STATUS = {
    'known_affected': AFFECTED,
    'first_affected': AFFECTED,
    'last_affected': AFFECTED,
    'fixed': FIXED,
    'first_fixed': FIXED,
    'known_not_affected': NOT_AFFECTED,
    'under_investigation': UNDER_INVESTIGATION,
}
REMEDIATION_CATEGORIES = ('vendor_fix', 'mitigation', 'workaround', 'none_available', 'no_fix_planned',
                          'optional_patch', 'fix_planned')


class NotCSAF(ValueError):
    """The JSON is not a CSAF document this reader can use."""


@dataclass
class Product:
    product_id: str
    name: str                                   # the full product name
    vendor: str = ''                            # the vendor branch ('' when the document does not say)
    product: str = ''                           # the product_name branch, else the product_family branch
    version: str = ''                           # a product_version branch: one version
    version_range: str = ''                     # a product_version_range branch: vers or free text
    model_numbers: list = field(default_factory=list)
    skus: list = field(default_factory=list)
    cpe: str = ''
    purl: str = ''
    statuses: set = field(default_factory=set)  # AFFECTED, FIXED, ... from all vulnerabilities
    uncertain: str = ''                         # why its version cannot be compared with an asset's
    open_ended: bool = False                    # CSAF 2.0: order numbers may be the first part of the number

    @property
    def order_numbers(self):
        return self.model_numbers + self.skus

    @property
    def version_spec(self):
        return self.version_range or self.version


@dataclass
class Advisory:
    csaf_version: str
    identifier: str
    title: str
    publisher: str
    publisher_category: str
    category: str
    version: str
    status: str
    published: str
    updated: str
    url: str
    severity: str
    tlp: str
    cves: list
    cvss_score: float | None
    products: dict          # product_id -> Product
    remediations: dict      # product_id -> [text]
    scores: dict            # product_id -> highest base score


def _text(value):
    return value.strip() if isinstance(value, str) else ''


def _helper(product):
    helper = product.get('product_identification_helper') or {}
    cpe = helper.get('cpe')
    purl = helper.get('purl')
    if isinstance(helper.get('purls'), list) and helper['purls']:  # CSAF 2.1: purls
        purl = helper['purls'][0]
    return {
        'model_numbers': [s.strip() for s in helper.get('model_numbers') or [] if isinstance(s, str) and s.strip()],
        'skus': [s.strip() for s in helper.get('skus') or [] if isinstance(s, str) and s.strip()],
        'cpe': _text(cpe),
        'purl': _text(purl),
    }


def _walk(branches, path, out):
    for branch in branches or []:
        if not isinstance(branch, dict):
            continue
        here = path + [(branch.get('category') or '', _text(branch.get('name')))]
        if isinstance(branch.get('product'), dict) and branch['product'].get('product_id'):
            product = branch['product']
            names = dict(here)
            out[product['product_id']] = Product(
                product_id=product['product_id'],
                name=_text(product.get('name')) or ' '.join(n for _c, n in here if n),
                vendor=names.get('vendor', ''),
                product=names.get('product_name') or names.get('product_family', ''),
                version=names.get('product_version', ''),
                version_range=names.get('product_version_range', ''),
                **_helper(product),
            )
        _walk(branch.get('branches'), here, out)


# Relationships where the referenced product is firmware running on the other: its version is the asset's
INSTALLED = {'installed_on', 'installed_with'}


def _combine(pid, full, part, whole, category):
    """
    The product a relationship (2.0) or product path (2.1) makes of two: `part` installed on, or a component of,
    `whole`. It has the order numbers and vendor of both (hardware first). The version is the firmware's for
    *installed on*; for a component (a library inside a product) only the product's own version counts, and when only
    the component has one, the asset's version cannot be compared with it.
    """
    sides = [p for p in (part, whole) if p]
    helper = _helper(full)
    combined = Product(
        product_id=pid,
        name=_text(full.get('name')) or ' / '.join(p.name for p in sides),
        vendor=next((p.vendor for p in (whole, part) if p and p.vendor), ''),
        product=next((p.product for p in (whole, part) if p and p.product), ''),
        model_numbers=helper['model_numbers'] + [n for p in (whole, part) if p for n in p.model_numbers],
        skus=helper['skus'] + [n for p in (whole, part) if p for n in p.skus],
        cpe=helper['cpe'], purl=helper['purl'],
    )
    versioned = sides if category in INSTALLED else [p for p in (whole,) if p]
    combined.version = next((p.version for p in versioned if p.version), '')
    combined.version_range = next((p.version_range for p in versioned if p.version_range), '')
    if category not in INSTALLED and part and part.version_spec and not combined.version_spec:
        combined.uncertain = f'the version given is of the component {part.name}'
    else:
        combined.uncertain = next((p.uncertain for p in versioned if p.uncertain), '')
    return combined


def products(document):
    """{product_id: Product} for every product the product tree names."""
    tree = document.get('product_tree') or {}
    found = {}
    _walk(tree.get('branches'), [], found)
    for product in tree.get('full_product_names') or []:
        if isinstance(product, dict) and product.get('product_id') and product['product_id'] not in found:
            found[product['product_id']] = Product(
                product_id=product['product_id'], name=_text(product.get('name')), **_helper(product))
    # Relationships and product paths may build on each other: resolve them until nothing new comes
    pending = [r for r in tree.get('relationships') or [] if isinstance(r, dict)]
    paths = [p for p in tree.get('product_paths') or [] if isinstance(p, dict)]
    for _round in range(5):
        progress, waiting = False, []
        for relation in pending:
            full = relation.get('full_product_name') or {}
            pid = full.get('product_id')
            part = found.get(relation.get('product_reference'))
            whole = found.get(relation.get('relates_to_product_reference'))
            if not pid or pid in found:
                continue
            if not (part and whole):
                waiting.append(relation)
                continue
            found[pid] = _combine(pid, full, part, whole, relation.get('category') or '')
            progress = True
        pending = waiting
        still = []
        for path in paths:
            full = path.get('full_product_name') or {}
            pid = full.get('product_id')
            if not pid or pid in found:
                continue
            steps = [s for s in path.get('subpaths') or [] if isinstance(s, dict)]
            product = found.get(path.get('beginning_product_reference'))
            if product is None or any(s.get('next_product_reference') not in found for s in steps):
                still.append(path)
                continue
            for step in steps:
                product = _combine(pid, full, product, found[step['next_product_reference']], step.get('category'))
            found[pid] = product
            progress = True
        paths = still
        if not progress:
            break
    return found


def _groups(document):
    return {g.get('group_id'): g.get('product_ids') or []
            for g in (document.get('product_tree') or {}).get('product_groups') or [] if isinstance(g, dict)}


def _base_scores(vulnerability):
    """(base score, product ids) per score of a vulnerability: CSAF 2.0 `scores`, 2.1 `metrics`."""
    for score in vulnerability.get('scores') or []:
        for key in ('cvss_v3', 'cvss_v2'):
            value = (score.get(key) or {}).get('baseScore')
            if isinstance(value, (int, float)):
                yield float(value), score.get('products') or []
                break
    for metric in vulnerability.get('metrics') or []:
        content = metric.get('content') or {}
        for key in ('cvss_v4', 'cvss_v3', 'cvss_v2'):
            value = (content.get(key) or {}).get('baseScore')
            if isinstance(value, (int, float)):
                yield float(value), metric.get('products') or []
                break


def parse(document):
    """An `Advisory` from a parsed CSAF document; raises NotCSAF when it is not one."""
    if not isinstance(document, dict) or not isinstance(document.get('document'), dict):
        raise NotCSAF('no "document" object: not a CSAF document')
    meta = document['document']
    tracking = meta.get('tracking') or {}
    publisher = meta.get('publisher') or {}
    if not _text(tracking.get('id')) or not _text(meta.get('title')) or not _text(publisher.get('name')):
        raise NotCSAF('a CSAF document has document.tracking.id, document.title and document.publisher.name')
    csaf_version = str(meta.get('csaf_version') or '')
    if csaf_version and not csaf_version.startswith('2.'):
        raise NotCSAF(f'CSAF version {csaf_version} is not supported (2.0, 2.1)')

    found = products(document)
    # CSAF 2.0 order numbers are "full or abbreviated": the 2.1 converter adds a "*" to each (CSAF 2.1, 3.2.x
    # conversion rules), so a 2.0 number matches the part numbers that start with it
    for product in found.values():
        product.open_ended = not csaf_version.startswith('2.1')
    groups = _groups(document)
    remediations, scores, cves, top = {}, {}, [], None
    for vulnerability in document.get('vulnerabilities') or []:
        if not isinstance(vulnerability, dict):
            continue
        if vulnerability.get('cve') and vulnerability['cve'] not in cves:
            cves.append(vulnerability['cve'])
        for key, status in PRODUCT_STATUS.items():
            for pid in (vulnerability.get('product_status') or {}).get(key) or []:
                if pid in found:
                    found[pid].statuses.add(status)
        for score, pids in _base_scores(vulnerability):
            top = score if top is None else max(top, score)
            for pid in pids:
                scores[pid] = max(scores.get(pid, 0.0), score)
        for remediation in vulnerability.get('remediations') or []:
            text = _text(remediation.get('details'))
            if remediation.get('url'):
                text = f'{text} {remediation["url"]}'.strip()
            if not text:
                continue
            category = (remediation.get('category') or '').replace('_', ' ')
            line = f'{category}: {text}' if category else text
            pids = list(remediation.get('product_ids') or [])
            for gid in remediation.get('group_ids') or []:
                pids += groups.get(gid, [])
            for pid in pids:
                if line not in remediations.setdefault(pid, []):
                    remediations[pid].append(line)

    references = [r for r in meta.get('references') or [] if isinstance(r, dict) and r.get('url')]
    # The page people read: a self reference that is not the JSON itself (Siemens lists both), else any self one
    own = [r['url'] for r in references if r.get('category') == 'self']
    url = next((u for u in own if not u.lower().endswith('.json')), own[0] if own else '')
    tlp = ((meta.get('distribution') or {}).get('tlp') or {}).get('label') or ''
    return Advisory(
        csaf_version=csaf_version,
        identifier=_text(tracking['id']),
        title=_text(meta['title']),
        publisher=_text(publisher['name']),
        publisher_category=_text(publisher.get('category')),
        category=_text(meta.get('category')),
        version=_text(tracking.get('version')),
        status=_text(tracking.get('status')),
        published=_text(tracking.get('initial_release_date')),
        updated=_text(tracking.get('current_release_date')),
        url=url,
        severity=_text((meta.get('aggregate_severity') or {}).get('text')),
        tlp=_text(tlp),
        cves=cves,
        cvss_score=top,
        products=found,
        remediations=remediations,
        scores=scores,
    )


#
# Versions and version ranges
#

_TOKEN = re.compile(r'\d+|[a-z]+')
# Words that number releases after a version without changing its order: "V3.0 SP1", "V2.9.4 HF2", "V16 Update 3"
_SUFFIX_WORDS = {'sp', 'hf', 'update', 'upd', 'patch', 'fp'}


def version_key(text):
    """
    A version as (release numbers, suffix numbers): "V2.9.4" -> ((2, 9, 4), ()); "V3.0 SP1" -> ((3, 0), (1,)) (a
    service pack or hotfix of a release). None for a version with other words ("2.0 beta", "1.2_IR27") or without a
    number: the order of those is not known.
    """
    text = (text or '').strip().lower()
    text = re.sub(r'^(v|sv|ver|version|fw|firmware)\s*\.?\s*(?=\d)', '', text)
    if not text or not text[0].isdigit():
        return None
    release, suffix, target = [], [], None
    for token in _TOKEN.findall(text):
        if token.isdigit():
            (release if target is None else suffix).append(int(token))
        elif token in _SUFFIX_WORDS and target is None and release:
            target = token
        else:
            return None
    return tuple(release), tuple(suffix)


def _pad(numbers, length):
    return tuple(numbers[:length]) + (0,) * max(length - len(numbers), 0)


def compare(a, b):
    """
    -1, 0 or 1: "V3.1" equals "3.1.0"; "V3.0 SP1" comes after "V3.0" and before "V3.1". None when either version
    cannot be ordered, or when only the suffix could tell ("V3.0 SP1" against "3.0.1": is the service pack of 3.0
    before or after that release?).
    """
    ka, kb = version_key(a), version_key(b)
    if ka is None or kb is None:
        return None
    (ra, sa), (rb, sb) = ka, kb
    if not sa and not sb:
        length = max(len(ra), len(rb))
        pa, pb = _pad(ra, length), _pad(rb, length)
        return (pa > pb) - (pa < pb)
    # Compare the releases as far as the release with the suffix goes
    length = max(len(r) for r, sfx in ((ra, sa), (rb, sb)) if sfx)
    pa, pb = _pad(ra, length), _pad(rb, length)
    if pa != pb:
        return (pa > pb) - (pa < pb)
    if any(ra[length:]) or any(rb[length:]):
        return None
    return (sa > sb) - (sa < sb)


_COMPARATORS = ('>=', '<=', '!=', '<', '>', '=')
_FREE_TEXT = re.compile(r'(>=|<=|=<|=>|<|>|=|before|prior to|up to|from)\s*(v?\s*\d[\w.\- ]*?)(?=\s*(?:>=|<=|<|>|=|'
                        r'and|,|;|\||$|before|prior|up to|from))', re.I)
_ALL = re.compile(r'^\s*(all|all versions|any|any version|\*)\s*$', re.I)


def _constraints(spec):
    """[(comparator, version)] of a vers string or a range written in words; None when it cannot be read."""
    spec = (spec or '').strip()
    if not spec:
        return None
    if spec.lower().startswith('vers:'):
        _scheme, _sep, body = spec[5:].partition('/')
        result = []
        for part in body.split('|'):
            part = part.strip()
            if part == '*':
                return [('*', '')]
            for comparator in _COMPARATORS:
                if part.startswith(comparator):
                    result.append((comparator, part[len(comparator):].strip()))
                    break
            else:
                result.append(('=', part))
        return result or None
    if _ALL.match(spec):
        return [('*', '')]
    words = {'before': '<', 'prior to': '<', 'up to': '<=', 'from': '>=', '=<': '<=', '=>': '>='}
    text = re.sub(r'^\s*all versions\s*', '', spec, flags=re.I)
    found = [(words.get(c.lower(), c), v.strip()) for c, v in _FREE_TEXT.findall(text)]
    if not found:
        return None
    leftover = _FREE_TEXT.sub(' ', text)
    if re.sub(r'\b(and|versions?|all)\b|[,;|]', ' ', leftover, flags=re.I).strip():
        return None  # words this does not understand: do not guess
    return found


def in_range(version, spec):
    """
    True or False when `version` is or is not inside the range `spec` (a vers string such as
    "vers:intdot/>=2.0|<2.9.4", "vers:all/*", or the common free-text forms "< V3.0 SP1", "All versions >= 2.1 and
    < 2.5"); None when either cannot be read or compared. Follows the vers specification's containment rules.
    """
    constraints = _constraints(spec)
    if constraints is None:
        return None
    if constraints[0][0] == '*':
        return True
    if not version or version_key(version) is None:
        return None
    ranged = []
    for comparator, bound in constraints:
        order = compare(version, bound)
        if order is None:
            return None
        if comparator == '=' and order == 0:
            return True
        if comparator == '!=' and order == 0:
            return False
        if comparator not in ('=', '!='):
            ranged.append((comparator, bound, order))
    if not ranged:
        return False
    ranged.sort(key=cmp_to_key(lambda x, y: compare(x[1], y[1])))

    def holds(comparator, order):
        return {'<': order < 0, '<=': order <= 0, '>': order > 0, '>=': order >= 0}[comparator]

    if len(ranged) == 1:
        return holds(ranged[0][0], ranged[0][2])
    for i, (comparator, _bound, order) in enumerate(ranged):
        if i == 0 and comparator in ('<', '<=') and holds(comparator, order):
            return True
        if i == len(ranged) - 1:
            if comparator in ('>', '>=') and holds(comparator, order):
                return True
            break
        nxt, _nbound, norder = ranged[i + 1]
        if comparator in ('>', '>=') and nxt in ('<', '<=') and holds(comparator, order) and holds(nxt, norder):
            return True
    return False


def version_matches(version, product):
    """
    Whether a firmware version falls under a product of the advisory: True, False, or None when it cannot be told
    (no version recorded, a range in words this does not read, versions that cannot be ordered). A product without
    a version or range stands for all its versions.
    """
    if product.uncertain:
        return None
    if product.version_range:
        return in_range(version, product.version_range)
    wildcard = re.fullmatch(r'v?(\d+(?:\.\d+)*)\.(?:x|\*)', product.version.strip().lower())
    if wildcard:
        # "6.4.x": every 6.4 release
        key = version_key(version)
        if key is None:
            return None
        prefix = tuple(int(n) for n in wildcard.group(1).split('.'))
        return _pad(key[0], len(prefix)) == prefix
    if product.version:
        if _ALL.match(product.version) or product.version.lower().startswith('vers:'):
            return in_range(version, product.version)
        if not version:
            return None
        order = compare(version, product.version)
        if order is None:
            return True if version.strip().lower() == product.version.strip().lower() else None
        return order == 0
    return True


#
# Order numbers
#

def normalise_order_number(text):
    """
    Order numbers compare without case and without spaces ("6ES7 511-1AK02-0AB0" = "6ES7511-1AK02-0AB0": vendors
    print the same number with and without a space after the prefix). Hyphens and dots stay.
    """
    return re.sub(r'\s+', '', (text or '')).upper()


# A wildcard pattern needs this many fixed characters to identify a product ("*" or "6ES7*" would match a range)
MIN_FIXED_CHARACTERS = 6


def order_number_matches(pattern, part_number, open_ended=False):
    """
    True when an order number of the advisory (`model_numbers` or `skus`, where `*` stands for any characters and
    `?` for one) matches a part number in NetBox. In CSAF 2.1 `\\*`, `\\?` and `\\\\` are the characters
    themselves; in 2.0 (`open_ended`) a number may be the first part of the part number, as if it ended in `*`.
    """
    pattern, part_number = normalise_order_number(pattern), normalise_order_number(part_number)
    if not pattern or not part_number:
        return False
    if open_ended and not pattern.endswith('*'):
        pattern += '*'
    fixed = re.sub(r'(?<!\\)[*?]', '', pattern) if not open_ended else re.sub(r'[*?]', '', pattern)
    if fixed != pattern and len(fixed) < MIN_FIXED_CHARACTERS:
        return False
    regex, escaped = [], False
    for char in pattern:
        if escaped:
            regex.append(re.escape(char))
            escaped = False
        elif char == '\\' and not open_ended:
            escaped = True
        elif char == '*':
            regex.append('.*')
        elif char == '?':
            regex.append('.')
        else:
            regex.append(re.escape(char))
    return re.fullmatch(''.join(regex), part_number) is not None
