# Security advisories (CSAF)

Vendors and CERTs publish security advisories as CSAF documents (Common Security Advisory Framework, an OASIS
standard: [CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html); 2.1 is a committee
specification since November 2026). `manage.py ot_advisories` reads them and matches each to the devices and
modules in NetBox: by manufacturer, part number and firmware version. What it finds is a list of *advisory
matches*, each with a status:

| Status | Means |
|---|---|
| *Affected* | The advisory names this part number, and the firmware version recorded is inside an affected version range (or the advisory says all versions are affected) |
| *Needs review* | Something ties the advisory to the asset, but not enough to say *affected*: a match on the model name alone, no firmware version recorded, a version or range that cannot be compared, a product still under investigation |
| *Fixed* | The firmware version is one the advisory says has the fix |
| *Not affected* | The advisory says so for this version, or the firmware version is outside every affected range |

The import never says *affected* when it is not sure. A person decides the rest: set the status, *decided by*
and *decided on* on the match (the date is filled in with today when the status changes and none is given). A
match someone decided keeps its status when the advisory is imported again; *needs review* is never a decision.

## Reading advisories

```bash
manage.py ot_advisories --source <file | directory | URL> [--source ...] [--since YYYY-MM-DD] [--dry-run]
```

A source is

- a CSAF document (`.json`), or a directory: every `*.json` below it;
- the URL of a CSAF document;
- the URL of a publisher's `provider-metadata.json` (CSAF 2.0 section 7): the command follows its ROLIE feeds for
  TLP:CLEAR / TLP:WHITE documents, or else its directories (`changes.csv`). Feeds for other TLP labels are
  skipped and reported;
- the URL of a ROLIE feed.

Publishers of OT advisories, checked on 2026-12-12:

| Publisher | Source | Order numbers in the documents |
|---|---|---|
| Siemens ProductCERT | `https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json` | Yes: the MLFB (`6ES7511-1AL03-0AB0`) for most hardware |
| CISA ICS advisories (republishes Siemens, Schneider Electric, Rockwell Automation, ABB, Hitachi Energy and many others) | the OT feed of [cisagov/CSAF](https://github.com/cisagov/CSAF): `https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/cisa-csaf-ot-feed-tlp-white.json` | Only where the vendor gave them (Siemens, some Schneider modules) |
| CERT@VDE trusted providers, one per vendor: Phoenix Contact, WAGO, Weidmüller, Pilz, Helmholz, ... | `https://<vendor>.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json` | Yes (Phoenix Contact item numbers, WAGO patterns such as `0750-821?-????-????`) |
| ABB PSIRT | `https://psirt.abb.com/.well-known/csaf/provider-metadata.json` | No: matches are by name, so *needs review* |
| Schneider Electric | `https://www.se.com/.well-known/csaf/provider-metadata.json` | No (the CISA republications sometimes have them) |

Some publishers refuse requests that do not come from a browser. Download such documents another way and point
`--source` at the directory.

What the command does:

- It keeps an advisory only when it matches a device or module in NetBox (`--keep-unmatched` keeps all of them).
  An advisory stored earlier is updated whatever it matches now.
- It stores the whole CSAF document with the advisory, so `ot_advisories --rematch` can match the stored
  advisories again after part numbers, modules or firmware versions changed, without fetching anything.
- `--since` skips documents last updated before that date; `--limit N` reads at most N documents per source (to
  try a large feed first).
- `--dry-run` shows what would change and saves nothing. `--branch NAME` and `--main` work as for the importer
  ([Working in a branch](branching.md)); `--user` names the user in the change log.

Run it on a schedule (a cron job or a NetBox system job) to keep the advisories current.

## How it matches

1. **Manufacturer.** The advisory's vendor (the `vendor` branch of its product tree) is compared with the
   manufacturer of the device type or module type, by name or slug, without case, punctuation and legal form:
   *Siemens AG*, *Siemens* and `siemens` are the same; *Phoenix Contact GmbH & Co. KG* is *Phoenix Contact*. Only
   devices and modules of a manufacturer the advisory names are looked at.
2. **Part number.** An order number of the advisory's product (`product_identification_helper.model_numbers` or
   `skus`) must equal the part number of the device type or module type, without case and spaces. `*` and `?`
   in the advisory's number are wildcards (WAGO writes `0750-821?-????-????`). In CSAF 2.0 a number may be the
   first part of a longer one, so it matches the part numbers that start with it, as the 2.0-to-2.1 conversion
   of the standard reads it; a pattern needs six fixed characters before it matches anything.
3. **Model name, as a last resort.** When no part number ties them, a product whose name is the model of the
   type (and that has no order number contradicting the type's part number) gives a match on the *model name
   only*, which is always *needs review*. Most ABB and Schneider Electric advisories only allow this.
4. **Firmware version.** The version is the custom field `ot_firmware_version` of the device, or of the module
   when the match is on a module (a PLC's CPU or communication module). It is compared with the product's version
   or range: `vers:` ranges (`vers:intdot/<4.2.0`, `vers:semver/>=1.0.0|<4.10.4`, `vers:all/*`), single versions,
   `6.4.x`, and ranges in words (`< V3.0 SP1`, `All versions >= 2.1 and < 2.5`). A leading `V` is ignored and
   `V3.1` equals `3.1.0`; a service pack or hotfix (`SP1`, `HF2`, `Update 3`) counts after its release. Anything
   else (`SV1.7_IR27`, `2.0 beta`) cannot be ordered and gives *needs review*.
5. **Firmware installed on hardware.** CSAF relationships (WAGO, Phoenix Contact) name firmware *installed on* a
   hardware product: the match uses the hardware's order numbers and the firmware's version. When the version
   belongs to a component inside the product (a library), it says nothing about the asset's own firmware, and
   the match is *needs review*.

The evidence of each match says which products of the advisory matched, what the advisory says about them and
why the status follows; the remediation lists what the advisory says to do for those products (often the
version with the fix, which many publishers only give in words).

Not in scope: finding vulnerabilities from network traffic, scores beyond what the advisory states, and advice on
what to do beyond the advisory's own remediation.

## Where advisories show

- *OT > Security advisories*: the advisory matches (filter on status, *affected or needs review*, site, zone,
  manufacturer, decided or not) and the advisories (with the open matches per advisory, and the products the
  document names with what it says about each). The CSAF document can be downloaded from the advisory page.
- A *Security advisories* panel on each device and module with matches, open ones first.
- *Open security advisories* on each zone page.
- The zone register: the open advisories of each zone's devices, next to the end of support.
- Two checks, for zones with an SL-T of 2 or more: `advisory-affected` (warning) for a device affected by an
  advisory, and `advisory-needs-review` (info) for one with an advisory to review.

## Permissions

`view_advisorymatch` shows the panels and the zone register column; the checks follow the same permission.
Advisories are filled in by the command; `add`/`change` on advisory matches are for the people who decide them.
