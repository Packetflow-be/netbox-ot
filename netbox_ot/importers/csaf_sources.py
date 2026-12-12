"""
Where `ot_advisories` reads CSAF documents from: a file, a directory (every *.json below it), or a URL of
  - one CSAF document;
  - a publisher's provider-metadata.json (CSAF 2.0 section 7.1.1): its ROLIE feeds for TLP:CLEAR / WHITE
    documents, else its directories (changes.csv);
  - a ROLIE feed (a JSON "feed" whose entries link to the documents).

Documents are read as data and never executed. Fetching goes through `fetch(url) -> bytes`, which tests replace.
"""
import csv
import datetime
import io
import json
from pathlib import Path
from urllib.parse import urljoin

MAX_BYTES = 32 * 1024 * 1024
TIMEOUT = 30
PUBLIC_TLP = {'CLEAR', 'WHITE'}


class SourceError(Exception):
    pass


def is_url(source):
    return str(source).lower().startswith(('https://', 'http://'))


def http_fetch(url):
    """GET a URL through NetBox's HTTP_PROXIES; the body as bytes (at most MAX_BYTES)."""
    import requests
    from django.conf import settings

    from netbox_ot import __version__

    if not is_url(url):
        raise SourceError(f'{url}: only http and https URLs are read')
    try:
        with requests.get(url, timeout=TIMEOUT, stream=True, proxies=getattr(settings, 'HTTP_PROXIES', None),
                          headers={'User-Agent': f'netbox-ot/{__version__}', 'Accept': 'application/json'}) as r:
            if r.status_code != 200:
                raise SourceError(f'{url}: HTTP {r.status_code}')
            body = bytearray()
            for chunk in r.iter_content(65536):
                body += chunk
                if len(body) > MAX_BYTES:
                    raise SourceError(f'{url}: larger than {MAX_BYTES // (1024 * 1024)} MB')
            return bytes(body)
    except requests.RequestException as e:
        raise SourceError(f'{url}: {e}')


def _json(data, where):
    try:
        return json.loads(data)
    except (ValueError, UnicodeDecodeError) as e:
        raise SourceError(f'{where}: not JSON ({e})')


def _date(text):
    """A date from an ISO date or date-time; None when there is none."""
    try:
        return datetime.date.fromisoformat(str(text or '')[:10])
    except ValueError:
        return None


def _newer(updated, since):
    day = _date(updated)
    return since is None or day is None or day >= since


def kind_of(data):
    if isinstance(data, dict):
        if isinstance(data.get('document'), dict):
            return 'document'
        if isinstance(data.get('feed'), dict):
            return 'rolie'
        if 'distributions' in data or 'metadata_version' in data or 'canonical_url' in data:
            return 'provider-metadata'
    return None


def rolie_entries(feed, base_url, since=None):
    """(url, updated) of the documents a ROLIE feed lists, updated on or after `since`."""
    for entry in (feed.get('feed') or {}).get('entry') or []:
        if not isinstance(entry, dict):
            continue
        url = (entry.get('content') or {}).get('src')
        if not url:
            links = [link for link in entry.get('link') or [] if isinstance(link, dict)]
            url = next((link.get('href') for link in links if link.get('rel') == 'self'), None)
        if url and _newer(entry.get('updated'), since):
            yield urljoin(base_url, url), entry.get('updated') or ''


def changes_entries(text, directory_url, since=None):
    """(url, updated) from a CSAF directory's changes.csv ("path","date" per line, newest first)."""
    base = directory_url.rstrip('/') + '/'
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2 or not row[0].strip().endswith('.json'):
            continue
        if not _newer(row[1], since):
            continue
        yield urljoin(base, row[0].strip()), row[1].strip()


def provider_documents(metadata, fetch, since=None, report=None):
    """
    The document URLs of a provider-metadata.json: from its public ROLIE feeds when it has any, else from its
    directories. A provider usually offers the same documents both ways.
    """
    distributions = [d for d in metadata.get('distributions') or [] if isinstance(d, dict)]
    feeds = []
    for distribution in distributions:
        for feed in (distribution.get('rolie') or {}).get('feeds') or []:
            label = str(feed.get('tlp_label') or '').upper()
            if feed.get('url') and label in PUBLIC_TLP:
                feeds.append(feed['url'])
            elif feed.get('url') and report:
                report(f'Skipped feed {feed["url"]}: TLP:{label or "?"} (only TLP:CLEAR / WHITE are read)')
    seen = set()
    if feeds:
        for url in feeds:
            data = _json(fetch(url), url)
            for doc_url, updated in rolie_entries(data, url, since):
                if doc_url not in seen:
                    seen.add(doc_url)
                    yield doc_url, updated
        return
    for distribution in distributions:
        directory = distribution.get('directory_url')
        if not directory:
            continue
        url = directory.rstrip('/') + '/changes.csv'
        text = fetch(url).decode('utf-8', 'replace')
        for doc_url, updated in changes_entries(text, directory, since):
            if doc_url not in seen:
                seen.add(doc_url)
                yield doc_url, updated


def read(source, fetch=None, since=None, report=None):
    """
    (where, parsed JSON or SourceError) for each CSAF document of `source`, a path or a URL. Errors of single
    documents are yielded, so one bad document does not stop the rest; an unreadable source raises SourceError.
    """
    fetch = fetch or http_fetch
    if is_url(source):
        data = _json(fetch(source), source)
        kind = kind_of(data)
        if kind == 'document':
            yield source, data
            return
        if kind == 'rolie':
            urls = rolie_entries(data, source, since)
        elif kind == 'provider-metadata':
            urls = provider_documents(data, fetch, since, report)
        else:
            raise SourceError(f'{source}: neither a CSAF document, a ROLIE feed nor a provider-metadata.json')
        for url, _updated in urls:
            try:
                yield url, _json(fetch(url), url)
            except SourceError as e:
                yield url, e
        return
    path = Path(source)
    if path.is_dir():
        files = sorted(p for p in path.rglob('*.json') if p.is_file())
    elif path.is_file():
        files = [path]
    else:
        raise SourceError(f'{source}: no such file or directory')
    for file in files:
        try:
            if file.stat().st_size > MAX_BYTES:
                raise SourceError(f'{file}: larger than {MAX_BYTES // (1024 * 1024)} MB')
            yield str(file), _json(file.read_bytes(), file)
        except (OSError, SourceError) as e:
            yield str(file), e if isinstance(e, SourceError) else SourceError(f'{file}: {e}')
