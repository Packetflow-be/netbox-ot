import datetime
from collections import Counter

from django.core.exceptions import ValidationError
from django.core.management.base import CommandError
from django.db import transaction

from netbox_ot import csaf
from netbox_ot.advisories import rematch, store
from netbox_ot.branching import BranchCommand, change_logging, changelog_user
from netbox_ot.importers.csaf_sources import SourceError, kind_of, read


class Command(BranchCommand):
    help = ('Read CSAF security advisories (a file, a directory, or the URL of a document, a ROLIE feed or a '
            "publisher's provider-metadata.json), keep those that name a device or module in NetBox, and match "
            'them by manufacturer, part number and firmware version')
    follows_settings = True

    def writes(self, options):
        return not options.get('dry_run')

    def add_arguments(self, parser):
        parser.add_argument('--source', action='append', default=[], metavar='PATH_OR_URL',
                            help='CSAF document, directory of documents, ROLIE feed or provider-metadata.json '
                                 '(repeatable)')
        parser.add_argument('--since', metavar='YYYY-MM-DD',
                            help='Only documents updated on or after this date')
        parser.add_argument('--limit', type=int, metavar='N', help='Read at most N documents per source')
        parser.add_argument('--keep-unmatched', action='store_true',
                            help='Also store advisories that match no device or module')
        parser.add_argument('--rematch', action='store_true',
                            help='Match the stored advisories again (after part numbers or firmware versions '
                                 'changed); with --source, after reading')
        parser.add_argument('--user', help='Username recorded in the change log (default: first superuser)')
        parser.add_argument('--dry-run', action='store_true', help='Show what would change, then roll back')

    def handle(self, *args, **options):
        if not options['source'] and not options['rematch']:
            raise CommandError('Give --source (a file, directory or URL), or --rematch')
        since = None
        if options['since']:
            try:
                since = datetime.date.fromisoformat(options['since'])
            except ValueError:
                raise CommandError(f'--since {options["since"]}: give a date as YYYY-MM-DD')
        user = changelog_user(options['user'], required=not options['dry_run'])
        totals, matches, problems = Counter(), Counter(), []
        self.done = set()
        with transaction.atomic(using=self.db_alias), change_logging(None if options['dry_run'] else user):
            for source in options['source']:
                self._read(source, since, options, totals, matches, problems)
            if options['rematch']:
                self._rematch(totals, matches)
            if options['dry_run']:
                transaction.set_rollback(True, using=self.db_alias)

        for line in problems[:20]:
            self.stderr.write(line)
        if len(problems) > 20:
            self.stderr.write(f'... and {len(problems) - 20} more')
        if options['source']:
            self.stdout.write(
                f"Documents: {totals['read']} read, {totals['not-csaf']} not CSAF or unreadable, "
                f"{totals['older']} older than --since"
                + (f", {totals['invalid']} refused" if totals['invalid'] else ''))
            self.stdout.write(
                f"Advisories: {totals['created']} created, {totals['updated']} updated, {totals['unchanged']} "
                f"unchanged, {totals['skipped']} matching no device or module (not stored)")
        if options['rematch']:
            self.stdout.write(f"Matched again: {totals['rematched']} stored advisories")
        self.stdout.write(
            f"Matches: {matches['created']} created, {matches['updated']} updated, {matches['removed']} removed, "
            f"{matches['kept']} kept as a person decided them")
        self.stdout.write(
            f"Now: {matches['affected']} affected, {matches['needs-review']} need review, {matches['fixed']} fixed, "
            f"{matches['not-affected']} not affected")
        if options['dry_run']:
            self.stdout.write(self.style.WARNING('Dry run: nothing saved'))

    def _read(self, source, since, options, totals, matches, problems):
        try:
            documents = read(source, since=since, report=problems.append)
            for n, (where, data) in enumerate(documents, start=1):
                if options['limit'] and n > options['limit']:
                    break
                if isinstance(data, SourceError):
                    totals['not-csaf'] += 1
                    problems.append(f'Skipped {data}')
                    continue
                try:
                    parsed = csaf.parse(data)
                except csaf.NotCSAF as e:
                    totals['not-csaf'] += 1
                    if kind_of(data) is None:  # a feed or provider metadata in a directory is no news
                        problems.append(f'Skipped {where}: {e}')
                    continue
                totals['read'] += 1
                updated = (parsed.updated or parsed.published)[:10]
                if since and updated and updated < since.isoformat():
                    totals['older'] += 1
                    continue
                try:
                    with transaction.atomic(using=self.db_alias):
                        advisory, action, counts = store(parsed, data, where,
                                                         keep_unmatched=options['keep_unmatched'])
                except ValidationError as e:
                    totals['invalid'] += 1
                    problems.append(f'Not stored {where} ({parsed.identifier}): {"; ".join(e.messages)}')
                    continue
                totals[action] += 1
                matches.update(counts)
                if advisory is not None:
                    self.done.add(advisory.pk)
                if advisory is not None and counts:
                    self.stdout.write(f'{advisory.identifier} ({action}): {self._summary(counts)}  {parsed.title}')
        except SourceError as e:
            raise CommandError(str(e))

    def _rematch(self, totals, matches):
        from netbox_ot.models import Advisory

        for advisory in Advisory.objects.exclude(pk__in=self.done).order_by('pk'):
            try:
                counts = rematch(advisory)
            except csaf.NotCSAF as e:
                self.stderr.write(f'{advisory}: stored document cannot be read ({e})')
                continue
            totals['rematched'] += 1
            matches.update(counts)
            if counts['created'] or counts['updated'] or counts['removed']:
                self.stdout.write(f'{advisory.identifier} (matched again): {self._summary(counts)}')

    @staticmethod
    def _summary(counts):
        parts = [f'{counts[s]} {s.replace("-", " ")}' for s in ('affected', 'needs-review', 'fixed', 'not-affected')
                 if counts[s]]
        return ', '.join(parts) or 'no matches left'
