"""
The plugin keeps a Purdue level on devices and virtual machines, a security level capability (SL-C) on
devices and device types, a firmware version on devices and modules, and what an asset register asks per asset
(importance, owner, supplier, support contract) on devices and virtual machines, as NetBox custom fields (no
change to core tables). They are created after `migrate` when missing and never overwritten, so an admin may
relabel or regroup them. Disable with PLUGINS_CONFIG create_custom_fields=False.
"""
import logging

from django.conf import settings

from .choices import ImportanceChoices, PurdueLevelChoices

logger = logging.getLogger('netbox.plugins.netbox_ot')

PURDUE_CF_NAME = 'ot_purdue_level'
PURDUE_CHOICE_SET_NAME = 'IEC 62443 Purdue levels'
PURDUE_CF_MODELS = (('dcim', 'device'), ('virtualization', 'virtualmachine'))
SLC_CF_NAME = 'ot_sl_capability'
SLC_CF_MODELS = (('dcim', 'device'), ('dcim', 'devicetype'))
SLC_REGEX = r'^[0-4]( ?, ?[0-4]){6}$|^[0-4]$'
FIRMWARE_CF_NAME = 'ot_firmware_version'
FIRMWARE_CF_MODELS = (('dcim', 'device'), ('dcim', 'module'))
ASSET_CF_MODELS = (('dcim', 'device'), ('virtualization', 'virtualmachine'))
IMPORTANCE_CF_NAME = 'ot_importance'
IMPORTANCE_CHOICE_SET_NAME = 'OT importance'
# A device role (also the role of a virtual machine) carries the starting value for its assets
IMPORTANCE_CF_MODELS = ASSET_CF_MODELS + (('dcim', 'devicerole'),)
OWNER_CF_NAME = 'ot_owner'
SUPPLIER_CF_NAME = 'ot_supplier'
CONTRACT_CF_NAME = 'ot_support_contract'
ASSET_CF_GROUP = 'Asset register'


def ensure_custom_fields(sender=None, **kwargs):
    if not settings.PLUGINS_CONFIG.get('netbox_ot', {}).get('create_custom_fields', True):
        return
    from django.apps import apps

    from core.models import ObjectType
    from extras.choices import CustomFieldTypeChoices
    from extras.models import CustomField, CustomFieldChoiceSet

    choice_set, created = CustomFieldChoiceSet.objects.get_or_create(
        name=PURDUE_CHOICE_SET_NAME,
        defaults={
            'description': 'Purdue reference model levels (netbox-ot)',
            'extra_choices': [[value, str(label)] for value, label in PurdueLevelChoices.CHOICES],
            'choice_colors': dict(PurdueLevelChoices.colors),
        },
    )
    if created:
        logger.info('Created custom field choice set %s', PURDUE_CHOICE_SET_NAME)

    cf, created = CustomField.objects.get_or_create(
        name=PURDUE_CF_NAME,
        defaults={
            'type': CustomFieldTypeChoices.TYPE_SELECT,
            'label': 'Purdue level',
            'group_name': 'IEC 62443',
            'description': 'Purdue reference model level of this asset (netbox-ot)',
            'choice_set': choice_set,
        },
    )
    if created:
        cf.object_types.set([
            ObjectType.objects.get_for_model(apps.get_model(app_label, model))
            for app_label, model in PURDUE_CF_MODELS
        ])
        logger.info('Created custom field %s', PURDUE_CF_NAME)

    cf, created = CustomField.objects.get_or_create(
        name=SLC_CF_NAME,
        defaults={
            'type': CustomFieldTypeChoices.TYPE_TEXT,
            'label': 'SL-C',
            'group_name': 'IEC 62443',
            'description': 'Security level capability per FR (IAC,UC,SI,DC,RDF,TRE,RA), e.g. "2,2,2,1,2,1,1", or one '
                           'level for all. On a device it overrides its device type (netbox-ot)',
            'validation_regex': SLC_REGEX,
        },
    )
    if created:
        cf.object_types.set([
            ObjectType.objects.get_for_model(apps.get_model(app_label, model))
            for app_label, model in SLC_CF_MODELS
        ])
        logger.info('Created custom field %s', SLC_CF_NAME)

    cf, created = CustomField.objects.get_or_create(
        name=FIRMWARE_CF_NAME,
        defaults={
            'type': CustomFieldTypeChoices.TYPE_TEXT,
            'label': 'Firmware version',
            'group_name': 'Lifecycle',
            'description': 'Firmware or software version running on this device or module, e.g. "V2.9.4" for a '
                           'PLC CPU module (netbox-ot)',
        },
    )
    if created:
        cf.object_types.set([
            ObjectType.objects.get_for_model(apps.get_model(app_label, model))
            for app_label, model in FIRMWARE_CF_MODELS
        ])
        logger.info('Created custom field %s', FIRMWARE_CF_NAME)

    def object_types(models):
        return [ObjectType.objects.get_for_model(apps.get_model(app_label, model)) for app_label, model in models]

    importance_set, created = CustomFieldChoiceSet.objects.get_or_create(
        name=IMPORTANCE_CHOICE_SET_NAME,
        defaults={
            'description': 'How much the operation depends on an asset (netbox-ot)',
            'extra_choices': [[value, str(label)] for value, label in ImportanceChoices.CHOICES],
            'choice_colors': dict(ImportanceChoices.colors),
        },
    )
    if created:
        logger.info('Created custom field choice set %s', IMPORTANCE_CHOICE_SET_NAME)
    contact = ObjectType.objects.get_for_model(apps.get_model('tenancy', 'contact'))
    for name, models, defaults in (
        (IMPORTANCE_CF_NAME, IMPORTANCE_CF_MODELS, {
            'type': CustomFieldTypeChoices.TYPE_SELECT,
            'label': 'Importance',
            'description': 'What stops when this asset fails or is tampered with. On a device role: the starting '
                           'value for its devices and virtual machines; an asset\'s own value overrides it '
                           '(netbox-ot)',
            'choice_set': importance_set,
        }),
        (OWNER_CF_NAME, ASSET_CF_MODELS, {
            'type': CustomFieldTypeChoices.TYPE_OBJECT,
            'label': 'Owner',
            'description': 'The person who answers for this asset. Empty: the accountable person of its zone '
                           '(netbox-ot)',
            'related_object_type': contact,
        }),
        (SUPPLIER_CF_NAME, ASSET_CF_MODELS, {
            'type': CustomFieldTypeChoices.TYPE_OBJECT,
            'label': 'Supplier',
            'description': 'The supplier or integrator that maintains this asset (netbox-ot)',
            'related_object_type': contact,
        }),
        (CONTRACT_CF_NAME, ASSET_CF_MODELS, {
            'type': CustomFieldTypeChoices.TYPE_TEXT,
            'label': 'Support contract',
            'description': 'Reference of the maintenance or support contract that covers this asset, e.g. '
                           '"SC-2026-014, until 2028-12-31" (netbox-ot)',
        }),
    ):
        cf, created = CustomField.objects.get_or_create(
            name=name, defaults={'group_name': ASSET_CF_GROUP, **defaults})
        if created:
            cf.object_types.set(object_types(models))
            logger.info('Created custom field %s', name)


def get_purdue_level(obj):
    """The asset's Purdue level value ('' when unset)."""
    return (getattr(obj, 'custom_field_data', None) or {}).get(PURDUE_CF_NAME) or ''


def get_firmware_version(obj):
    """The firmware version recorded on a device or module ('' when unset)."""
    return (getattr(obj, 'custom_field_data', None) or {}).get(FIRMWARE_CF_NAME) or ''


def get_sl_capability(device):
    """The device's SL-C vector: its own custom field, else its device type's, else None."""
    from django.core.exceptions import ValidationError

    from . import sl

    for obj in (device, getattr(device, 'device_type', None)):
        value = (getattr(obj, 'custom_field_data', None) or {}).get(SLC_CF_NAME)
        if value:
            try:
                return sl.parse(value)
            except ValidationError:
                return None
    return None


def _value(obj, name):
    return (getattr(obj, 'custom_field_data', None) or {}).get(name)


def get_importance(obj):
    """
    (value, role): the importance of a device or virtual machine. `role` is the device role the value comes from
    when the asset has none of its own, else None. ('', None) when neither has one.
    """
    value = _value(obj, IMPORTANCE_CF_NAME)
    if value:
        return value, None
    role = getattr(obj, 'role', None)
    value = _value(role, IMPORTANCE_CF_NAME)
    return (value, role) if value else ('', None)


def _contact_id(obj, name):
    # A pk, as NetBox stores an object custom field. Anything else (a field an admin made as text or multi-object
    # with create_custom_fields off) is not an owner the register can resolve
    value = _value(obj, name)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def get_owner_id(obj):
    """The pk of the contact in the asset's own owner field, or None."""
    return _contact_id(obj, OWNER_CF_NAME)


def get_supplier_id(obj):
    """The pk of the contact that supplies or maintains the asset, or None."""
    return _contact_id(obj, SUPPLIER_CF_NAME)


def get_contacts(ids, user=None):
    """
    (contacts, hidden) for owner and supplier pks: the contacts `user` may view, by pk, and the pks of contacts
    that exist but the user may not view. A pk whose contact was deleted is in neither: NetBox leaves it in the
    custom field, and the asset counts as having none.
    """
    from tenancy.models import Contact

    ids = {i for i in ids if i}
    if not ids:
        return {}, set()
    contacts = Contact.objects.filter(pk__in=ids)
    visible = (contacts.restrict(user, 'view') if user is not None else contacts).in_bulk()
    missing = ids - visible.keys()
    hidden = set(Contact.objects.filter(pk__in=missing).values_list('pk', flat=True)) if missing else set()
    return visible, hidden


def get_support_contract(obj):
    """The support contract reference recorded on the asset ('' when unset)."""
    return _value(obj, CONTRACT_CF_NAME) or ''
