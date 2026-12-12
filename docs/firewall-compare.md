# Comparing a firewall's policy with the flows

In most plants the OT firewall's policy is the only written statement of what may cross between zones.
`ot_firewall_compare` reads that policy from a configuration file and holds it against what netbox-ot already
knows about a site:

- what actually runs: the flows that came from captures (`ot_import`), with their last-seen time
- what a person decided: the verdict of each flow (allowed, not allowed, expiry date)
- the zones: their prefixes and the addresses of their member devices and VMs

It reads only. Nothing is written to NetBox (no flows, no evidence, no conduits, no devices) and nothing is sent to
the firewall. A policy is never turned into a flow: a flow stays what was observed or decided.

First version: FortiGate (FortiOS 7.0 to 7.6), IPv4, from a file. The parser sits behind a small interface
(`netbox_ot/firewall/`): another vendor needs a parser that fills the same vendor-neutral model.

## Getting the configuration

Any of these works; the parser skips the sections it does not need and ignores CLI prompts.

- A configuration backup (*System > Configuration > Backup*), plain text (not encrypted).
- `show` or `show full-configuration` on the CLI, saved to a file.
- Only the sections that matter, one after the other (`| grep .` stops the CLI from paging):

  ```text
  show system global | grep .
  show system settings | grep .
  show system interface | grep .
  show system zone | grep .
  show system sdwan | grep .
  show router static | grep .
  show firewall address | grep .
  show firewall addrgrp | grep .
  show firewall service custom | grep .
  show firewall service group | grep .
  show firewall vip | grep .
  show firewall vipgrp | grep .
  show firewall policy | grep .
  ```

  On a FortiGate with VDOMs, run them inside the VDOM (`config vdom`, `edit <name>`) and the interfaces under
  `config global`.

An account with a read-only admin profile is enough. A backup file can hold password hashes and pre-shared keys
in encrypted form: keep it where you keep the firewall's backups, and delete the copy once the report is made.

## Running it

```bash
manage.py ot_firewall_compare --source plant-fw01.conf --site plant-a --device plant-fw01
```

| Option | Does |
|---|---|
| `--source FILE` | The configuration; `-` reads standard input |
| `--site SLUG` | The site whose zones and flows to compare |
| `--vendor fortigate` | The parser (only FortiGate for now) |
| `--vdom NAME` | The VDOM to read; required for a configuration with several |
| `--device NAME` | The firewall in NetBox: lists the compared flows whose conduit does not name it as enforcing device. It must exist; the command creates nothing |
| `--vrf NAME_OR_RD` | VRF of the site's prefixes and addresses (default: the global table) |
| `--suggest-zone-map FILE` | Writes the networks on the firewall's interfaces that no zone holds as a draft zone map (the CSV of `ot_import --zone-map`) |
| `--json` | The whole result as JSON |
| `--fail-on error\|warning\|info\|never` | Exit status 1 on a finding of this severity or worse (default: never) |
| `-v 2` | Also lists every policy in order, the flows the policy permits and the flows not compared |

## How a flow is compared

For each connection a flow opens (a reverse-connect flow is opened by its destination zone, a brokered flow by
both ends towards the broker: see [connection models](data-model.md#connection-models)) and each of its ports:

1. **Route.** The source and destination zones' addresses are placed on the firewall's interfaces: connected
   networks and static routes of enabled interfaces, most specific first, the rest on the default route. Two zones
   behind one interface do not pass the firewall and are not compared.
2. **Match.** The policies are walked in the order the configuration lists them (FortiOS evaluates them top down
   and the first match decides; the order is not the policy id). Disabled policies and IPv6-only policies are
   skipped. A policy matches on its source and destination interfaces (a FortiOS zone or SD-WAN zone stands for
   its member interfaces, `any` for all), source and destination addresses, and service. When nothing matches,
   the implicit deny decides. Two interfaces in one FortiOS zone with `intrazone allow` pass without a policy.
3. **Outcome.** A zone is a set of addresses and a policy rarely names exactly that set, so a match can be full,
   partial or unknown:

   | Outcome | Meaning |
   |---|---|
   | permitted | every connection on every port meets an accept policy first |
   | partly | some addresses or ports are permitted and others denied, usually because the policy names hosts and the zone is a subnet |
   | maybe | the answer depends on an object that could not be resolved |
   | denied | a deny policy or the implicit deny meets it first |

Flows are compared with the ports they were observed on. A flow without ports gets its protocol's usual ports
(as in the [firewall rule export](firewall-rules.md)); for a flow with neither, a policy with service `ALL`
matches fully and any other service makes the outcome *maybe*. Layer-2 flows (GOOSE, EtherCAT) and flows from or to a zone without prefixes or member addresses (often an
external supplier zone) are listed as not compared.

## Findings

| Check | Severity | When |
|---|---|---|
| `policy-permits-denied-flow` | error | the firewall permits a flow, or part of it, whose verdict is *not allowed*, or *allowed* with an expiry date in the past |
| `policy-any-into-control` | error | an enabled accept policy with source, destination or service `all` reaches a control zone (Purdue level 0 or 1, or a safety zone) |
| `allowed-flow-without-policy` | warning | a flow with verdict *allowed* that the firewall denies entirely: a rule is missing, or the flow takes another path |
| `flow-without-policy` | warning | an observed flow without a verdict that the firewall denies entirely: it was seen somewhere the firewall does not see it, or the policy changed since |
| `vip-into-ot` | warning | a VIP or port forward leads to an address in an OT or safety zone at level 0 to 2, and an accept policy names it (with central NAT: the VIP alone) |
| `policy-without-flow` | info | an enabled accept policy that permits no flow NetBox holds: a path nobody documented, or one no longer used |

A *partly* permitted allowed flow is not a finding: that is what a well-written host-to-host policy against a
zone-to-zone flow looks like. The report shows it with the policies involved.

These findings come from the command, not from `ot_check`: the policy is not stored in NetBox, so `ot_check` has
nothing to run them on.

## What the parser reads and what it leaves out

FortiOS `show` leaves out settings at their default value, and the parser applies the documented defaults: a
policy without `set action` denies, an address without `set subnet` is `0.0.0.0/0`, a static route without
`set dst` is a default route, a zone without `set intrazone` denies traffic between its interfaces.

| Object | Read as |
|---|---|
| Addresses: subnet, IP range, interface subnet | resolved |
| Address groups, nested, with `exclude-member` | resolved |
| `srcaddr-negate`, `dstaddr-negate`, `service-negate` | the complement |
| Services: TCP/UDP/SCTP port ranges (destination ports), IP protocol numbers, ICMP; service groups | resolved |
| VIPs (static NAT, port forward, server load balance) and VIP groups in a policy's destination | the mapped (inside) address |
| FQDN, geography, wildcard, MAC, route-tag and dynamic (SDN, FSSO, EMS tag) addresses; Internet Service Database objects; dynamic network services | listed as not resolved, never guessed: a match on them is *maybe* |
| Users, user groups, schedules other than `always`, ZTNA tags | the policy counts as matching, with a note: it only applies to those users or at those times |
| Policy-based IPsec (`action ipsec`) | accept, with a note |
| Interfaces with an address by DHCP or PPPoE | network unknown; a default route through them counts |

Not read: IPv6, local-in policies, proxy policies, security profiles, SD-WAN rules, dynamic routing (BGP, OSPF),
source NAT. In policy-based NGFW mode the accept or deny lives in the security policies, which this version does
not read: the firewall policies then count as accepting, the report says so, and what it calls permitted may
still be blocked there.

## Zones from the firewall

The report lists each interface with its networks and the zones of the site that hold them. Networks no zone holds
can be written as a draft zone map with `--suggest-zone-map zones.csv`: one line per network, the zone column
filled in with the FortiOS zone or interface name. Rename the zones, give their Purdue level and type, then import
with `ot_import --zone-map zones.csv` or create the zones in NetBox.
