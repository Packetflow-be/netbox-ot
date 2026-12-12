"""
Reading a firewall's policy, to compare what it permits with the flows NetBox holds.

  model.py      the vendor-neutral model every parser fills: interfaces, zones, policies in evaluation order with
                their addresses and services resolved to plain sets, NAT entries, and what could not be resolved
  fortigate.py  FortiOS configuration text (a backup file or `show` output) into that model
  compare.py    the model against a site's zones and flows: which policy permits which flow, and the findings

Another vendor needs a parser that returns a `FirewallConfig` and a line in PARSERS; the comparison stays as it is.
Nothing here connects to a firewall: the input is a file someone exported.
"""
from . import fortigate

PARSERS = {
    'fortigate': fortigate.parse,
}
