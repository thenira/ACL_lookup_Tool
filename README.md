# ACL Lookup Tool

A Python command-line tool for Cisco IOS routers that checks whether a given
traffic flow (source IP → destination IP, protocol, port) is already
permitted or denied by the ACLs currently configured on a router — without
needing to log into the device.

Built as a learning project to go from zero Python experience to a working
network-automation tool, one small function at a time.

## What it does

Given a source IP, destination IP, protocol, and port, the tool:

1. Reads a saved `show running-config` text file (no live SSH connection
   required).
2. Parses out interfaces, their IP addresses/subnets, and any ACLs bound to
   them (inbound/outbound).
3. Parses static routes (`ip route ...` lines) from the config.
4. For both the source and destination IP, works out which interface the
   traffic would arrive on / leave from:
   - Directly connected subnet, if there is one
   - Otherwise the most specific matching static route
   - Otherwise the default route, if one exists
5. Identifies whichever ACL is bound inbound (source side) and outbound
   (destination side) on those interfaces.
6. Parses the full ACL rule-by-rule (source/destination address forms —
   `host`, network+wildcard, `any` — protocol, and `eq <port>`) and evaluates
   the requested flow against it top-to-bottom, first-match-wins, exactly
   like the router itself would.
7. Prints a table plus a plain-language summary: is this traffic currently
   permitted, or not.

**This tool is read-only.** It never connects to or modifies a device — it
only parses a config file you've already saved locally.

## Usage

```bash
python3 acl_lookup.py
```

You'll be prompted for:

- Source IP
- Destination IP
- Protocol (`tcp`, `udp`, or `icmp`)
- Destination port (`1`–`65535`, or `any`)
- Path to a saved `show running-config` text file

Example output:

```
IP               INTERFACE            ACL IN     ACL OUT    ROUTE                RESULT
==============================================================================================================
10.1.1.5         GigabitEthernet0/0   INSIDE_IN  -          Directly Connected   [INSIDE_IN] PERMIT (matched: permit tcp 10.1.1.0 0.0.0.255 any eq 443)
10.2.2.5         GigabitEthernet0/1   DMZ_IN     DMZ_OUT    Directly Connected   [DMZ_OUT] PERMIT (matched: permit tcp host 10.1.1.5 host 10.2.2.5 eq 443)

SUMMARY
----------------------------------------
✅ This traffic IS currently permitted.
```

## Requirements

Python 3.8+ and the standard library only (`ipaddress`). No third-party
packages, no `requirements.txt` needed.

## Testing it

A sample/dummy running-config (`dummy_running_config.txt`) is included in
this repo so you can try the tool without a real device. It includes a mix
of directly connected interfaces, static routes (both next-hop-IP and
exit-interface styles), a default route, and several ACLs (named extended,
named standard, with `host`/network-wildcard/`any` sources) to exercise most
of the parsing logic.

## Known limitations

This is a v1, built deliberately as a learning exercise, and it has some
known gaps:

- **No dynamic routing.** Routes learned via OSPF/EIGRP/BGP aren't in a
  `show running-config` file at all — only directly connected and static
  routes are. A destination only reachable via a dynamic route will
  incorrectly fall back to the default route if one exists.
- **Named ports aren't normalized.** An ACL written with `eq https` won't be
  recognized as matching a request for port `443` — only literal numeric
  ports (or `any`) are compared.
- **`range` isn't supported**, only `eq`.
- **Numbered ACLs** (`access-list 101 permit ...`) aren't parsed — only
  named ACLs (`ip access-list extended/standard NAME`).
- **No hostname resolution** — despite the "IP/Hostname" prompt wording,
  only literal IP addresses are currently accepted.
- **Single flow at a time** — no batch/CSV mode yet.
- This tool tells you whether a flow is *already* permitted or denied; it
  does not generate or push a new ACL rule.

## Roadmap ideas

- Named-port and `range` support
- Numbered ACL parsing
- Optional `show ip route` file input, to restore accuracy for
  dynamically-learned routes
- Batch mode via CSV input
- Generate (but not push) the ACE text needed for a new rule

## Disclaimer

Always verify results against the actual device before making changes to
production ACLs. This tool works entirely from a point-in-time config
snapshot — if the device's live configuration has changed since you saved
the file, the results will be stale.
