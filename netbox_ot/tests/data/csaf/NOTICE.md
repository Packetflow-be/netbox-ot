# CSAF test fixtures

Excerpts of published CSAF 2.0 advisories, read on 2026-12-12, for the tests of `netbox_ot/csaf.py`,
`netbox_ot/advisories.py` and `manage.py ot_advisories`. Each keeps a few products (and the products they build on),
their product status, scores and remediation categories. Notes and remediation texts are replaced; identifiers,
product names, order numbers and versions are as published.

| File | Advisory | Publisher | Shape |
|---|---|---|---|
| `ssa-100665.json` | SSA-100665 | Siemens ProductCERT (`cert-portal.siemens.com/productcert/csaf/`) | `vendor > product_name > product_version_range`; MLFB in `model_numbers`; `vers:all/*` and `vers:intdot/<4.2.0`; a product without order number |
| `vde-2026-179.json` | VDE-2026-179 | WAGO (CERT@VDE trusted provider `wago.csaf-tp.certvde.com`) | hardware and firmware families joined by `installed_on` relationships; `?` wildcards in `model_numbers`; `vers:semver` range and a fixed version |
| `icsa-26-260-04.json` | ICSA-26-260-04 | CISA (republishing Schneider Electric; `cisagov/CSAF`) | modules with order numbers; `vers:intdot/<3.60` affected, `3.60` fixed; a version (`SV1.7_IR27`) that cannot be ordered |
| `abb-4jxd000128.json` | 4JXD000128 | ABB PSIRT (`psirt.abb.com/csaf/`) | no order numbers; `product_version` values `6.4.x` and free text |
