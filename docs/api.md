# REST API and GraphQL

All endpoints live under `/api/plugins/ot/` and use NetBox's own authentication, permissions, filtering,
pagination and `brief` mode. The browsable API and NetBox's OpenAPI schema (`/api/schema/`) describe every
field.

## Objects

| Endpoint | Object |
|---|---|
| `zones/` | Zones |
| `conduits/` | Conduits |
| `flows/` | Flows |
| `flow-hops/` | Ordered hops of a flow (device, VM or VPN tunnel) |
| `risk-assessments/` | Risk assessments of zones and conduits |
| `risk-scenarios/` | Threat scenarios of a detailed risk assessment ([Risk assessments](risk-assessments.md#threat-scenarios)) |
| `system-requirements/` | System requirements (IEC 62443-3-3) |
| `requirement-statuses/` | Status of a requirement per zone or conduit |
| `industrial-services/` | Industrial services on devices and VMs |
| `fieldbuses/` | Fieldbuses |
| `advisories/` | Security advisories (CSAF); the document itself only through GraphQL and the advisory page ([Security advisories](advisories.md)) |
| `advisory-matches/` | An advisory against a device or module, with its status (affected, needs review, fixed, not affected) |

Security level vectors (SL-T, SL-A) are lists of seven levels in FR order IAC, UC, SI, DC, RDF, TRE, RA. A
flow's ports are in `port_mappings`, in NetBox's `protocol/port` format (`tcp/502`).

Useful flow filters: `site_id`, `source_zone_id`, `destination_zone_id`, `conduit_id`, `protocol`, `allowed`,
`remote_access`, `modifying` (write, control or program access), `hop_device_id`.

## Views

| Endpoint | Returns | Needs |
|---|---|---|
| `GET access-map/?site_id=<id>[&max_level=<level>]` | The flows into zones at that Purdue level or below, in access-map order, with their hops ([Access map](access-map.md)) | `view_flow` |
| `GET checks/?site_id=<id>[&severity=...][&check=...]` | Consistency check findings ([Checks](checks-and-register.md)) | `view_zone` |
| `GET register/?site_id=<id>` | The site's zone and conduit register as JSON ([Register](checks-and-register.md#zone-register)) | `view_zone` |
| `GET overview/?site_id=<id>[&zone_id=<id>]` | Where the site stands, as numbers: security levels per foundational requirement, requirement statuses, risk and check findings ([OT overview](overview.md)) | `view_zone` |
| `GET firewall-rules/?site_id=<id>[&device_id=<id>][&include_denied=true]` | Vendor-neutral firewall rules ([Firewall rules](firewall-rules.md)) | `view_flow` |
| `GET machine-drawing/?site_id=<id>&location_id=<id>&tag=<slug>[&version=<text>]` | One machine: devices (firmware, addresses with NAT, modules), cables, the flows that cross it, their firewall-rule columns, access paths ([Machine drawing](machine-drawing.md)); any mix of site, location and tags | `dcim.view_device` |

## GraphQL

Each object has a single and a list query: `ot_zone` / `ot_zone_list`, `ot_conduit(_list)`,
`ot_flow(_list)`, `ot_flow_hop(_list)`, `ot_risk_assessment(_list)`, `ot_risk_scenario(_list)`,
`ot_system_requirement(_list)`, `ot_requirement_status(_list)`,
`ot_fieldbus(_list)`, `ot_industrial_service(_list)`, `ot_advisory(_list)` and `ot_advisory_match(_list)`.

Paginate every list query, as for NetBox's own objects: `pagination: {limit: 50}` with `offset`, or `start`
(the last `id` you received + 1) to page through large sites. Ask for `id` when you page with `start`.

```graphql
{
  ot_flow_list(filters: {remote_access: {exact: true}}, pagination: {limit: 50}) {
    id
    source_zone { name }
    destination_zone { name }
    protocol
    port_mappings
    allowed
  }
}
```

## Management commands

| Command | Does |
|---|---|
| `ot_demo [--large \| --capture] [--delete]` | Creates (or removes) the fictional demo plant; `--large` is a second plant of 35 zones and about 200 flows; `--capture` a site imported from a public capture (DFRWS 2023 elevator) |
| `ot_import <dir> --site <slug> ...` | Imports Zeek logs or observation files ([Importer](importer.md)) |
| `ot_check [--site <slug>] [--fail-on ...] [--json]` | Runs the consistency checks; exit status 1 on findings |
| `ot_rules [--site <slug>] [--device <firewall>] [--format csv\|json]` | Exports firewall rules |
| `ot_requirements [--csv FILE] [--dry-run]` | Loads the IEC 62443-3-3 requirement identifiers, and levels and wording from your copy ([System requirements](requirements.md)) |
| `ot_advisories --source <file\|dir\|URL> [--since DATE] [--rematch] [--dry-run]` | Reads CSAF security advisories and matches them to devices and modules ([Security advisories](advisories.md)) |

With netbox-branching installed, all six take `--branch NAME`, and `ot_demo`, `ot_import` and `ot_advisories` also `--main`
(see [Working in a branch](branching.md)). `ot_demo` takes `--user` for the change log.
