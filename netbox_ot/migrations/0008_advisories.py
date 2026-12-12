# Security advisories (CSAF) matched to devices and modules (#17). Dependencies are the oldest migrations of the
# NetBox 4.7.0 apps that already hold the referenced models (Device, Module, Contact, Owner, Tag), so the plugin
# installs on 4.7.0 as well.

import django.contrib.postgres.fields
import django.db.models.deletion
import netbox.models.deletion
import taggit.managers
import utilities.json
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('dcim', '0250_cooling_infrastructure'),
        ('extras', '0144_customfield_status'),
        ('netbox_ot', '0007_risk_scenarios'),
        ('tenancy', '0026_consolidate_unique_constraints'),
        ('users', '0016_default_ordering_indexes'),
    ]

    operations = [
        migrations.CreateModel(
            name='Advisory',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(auto_now_add=True, null=True)),
                ('last_updated', models.DateTimeField(auto_now=True, null=True)),
                ('custom_field_data', models.JSONField(blank=True, default=dict, encoder=utilities.json.CustomFieldJSONEncoder)),
                ('description', models.CharField(blank=True, max_length=200)),
                ('comments', models.TextField(blank=True)),
                ('identifier', models.CharField(db_collation='natural_sort', max_length=100)),
                ('title', models.CharField(max_length=500)),
                ('publisher', models.CharField(max_length=200)),
                ('version', models.CharField(blank=True, max_length=50)),
                ('published', models.DateTimeField(blank=True, null=True)),
                ('updated', models.DateTimeField(blank=True, null=True)),
                ('cvss_score', models.DecimalField(blank=True, decimal_places=1, max_digits=3, null=True)),
                ('severity', models.CharField(blank=True, max_length=50)),
                ('cves', django.contrib.postgres.fields.ArrayField(base_field=models.CharField(max_length=30), blank=True, default=list)),
                ('link', models.URLField(blank=True, max_length=500)),
                ('source', models.CharField(blank=True, max_length=500)),
                ('document', models.JSONField(blank=True, default=dict)),
                ('owner', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name='+', to='users.owner')),
                ('tags', taggit.managers.TaggableManager(through='extras.TaggedItem', to='extras.Tag')),
            ],
            options={
                'verbose_name': 'advisory',
                'verbose_name_plural': 'advisories',
                'ordering': ('-published', 'identifier'),
            },
            bases=(netbox.models.deletion.DeleteMixin, models.Model),
        ),
        migrations.CreateModel(
            name='AdvisoryMatch',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(auto_now_add=True, null=True)),
                ('last_updated', models.DateTimeField(auto_now=True, null=True)),
                ('custom_field_data', models.JSONField(blank=True, default=dict, encoder=utilities.json.CustomFieldJSONEncoder)),
                ('description', models.CharField(blank=True, max_length=200)),
                ('comments', models.TextField(blank=True)),
                ('status', models.CharField(default='needs-review', max_length=20)),
                ('matched_on', models.CharField(default='manual', max_length=20)),
                ('products', models.TextField(blank=True)),
                ('firmware_version', models.CharField(blank=True, max_length=100)),
                ('evidence', models.TextField(blank=True)),
                ('remediation', models.TextField(blank=True)),
                ('decided_on', models.DateField(blank=True, null=True)),
                ('advisory', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='matches', to='netbox_ot.advisory')),
                ('decided_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name='ot_advisory_decisions', to='tenancy.contact')),
                ('device', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='ot_advisory_matches', to='dcim.device')),
                ('module', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.CASCADE, related_name='ot_advisory_matches', to='dcim.module')),
                ('owner', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.PROTECT, related_name='+', to='users.owner')),
                ('tags', taggit.managers.TaggableManager(through='extras.TaggedItem', to='extras.Tag')),
            ],
            options={
                'verbose_name': 'advisory match',
                'verbose_name_plural': 'advisory matches',
                'ordering': ('advisory', 'device', 'module'),
            },
            bases=(netbox.models.deletion.DeleteMixin, models.Model),
        ),
        migrations.AddConstraint(
            model_name='advisory',
            constraint=models.UniqueConstraint(fields=('publisher', 'identifier'), name='netbox_ot_advisory_unique_publisher_identifier', violation_error_message='This publisher already has an advisory with this identifier.'),
        ),
        migrations.AddConstraint(
            model_name='advisorymatch',
            constraint=models.UniqueConstraint(condition=models.Q(('module__isnull', True)), fields=('advisory', 'device'), name='netbox_ot_advisorymatch_unique_advisory_device', violation_error_message='This advisory is already matched to this device.'),
        ),
        migrations.AddConstraint(
            model_name='advisorymatch',
            constraint=models.UniqueConstraint(condition=models.Q(('module__isnull', False)), fields=('advisory', 'module'), name='netbox_ot_advisorymatch_unique_advisory_module', violation_error_message='This advisory is already matched to this module.'),
        ),
    ]
