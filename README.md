# ASN Route Sync

Keeps routes in sync with the prefixes announced by a set of ASNs (taken from
[RIPEstat](https://stat.ripe.net/)) plus the addresses of resolved DNS names.

Two targets are supported:

* `netbird` - creates, updates and deletes routes through the NetBird
  Management API, for one or more exits (routing peer + distribution groups)
* `wireguard` - maintains a route file (one CIDR per line) and adds / deletes
  kernel routes on a WireGuard interface

## How it works

1. Fetch the announced prefixes of every configured ASN from RIPEstat and
   resolve `dns_names`. If any ASN fails to load, the run is aborted: a
   partial list would delete the routes of that ASN.
2. Merge the prefixes, optionally fold neighbours into supernets
   (`aggregate.min_fill`), then subtract `exclude`.
3. Diff the result against the target and apply only the difference.

Only routes owned by the script are ever changed or deleted:

* **netbird** - a route is owned when its description starts with
  `Managed by RIPE sync:`; other routes are left alone.
* **wireguard** - the route file is the record of what the script manages.
  Additions are diffed against the kernel routing table, so routes lost on an
  interface restart come back on the next run; deletions are limited to
  prefixes from the file.

### NetBird exits

`netbird.exits` lists where the routes go. An exit is a routing peer plus the
distribution groups that receive its routes:

```yaml
asns: [AS15169, AS32934]
netbird:
  exits:
    - name: ams                 # routes the top-level asns / dns_names
      peer_id: AMS_ROUTING_PEER_ID
      groups: [AMS_GROUP_ID]
    - name: tur                 # routes only what is listed here
      peer_id: TUR_ROUTING_PEER_ID
      groups: [TUR_GROUP_ID]
      asns: [AS15169]
```

Here AS15169 gets two sets of routes: one via the `ams` peer for the `ams`
group and one via the `tur` peer for the `tur` group.

* Every exit gets its own routes: prefixes are merged, aggregated and
  excluded per exit, over that exit's sources only. The number of routes
  grows accordingly.
* A route belongs to an exit by the tag in its description
  (`Managed by RIPE sync: [tur] route to ...`) and its `network_id` starts
  with the exit name. NetBird treats routes that share `network_id` and
  network as one highly available route, so the ids must differ.
* When an exit's `peer_id`, `groups`, `metric` or `masquerade` change, its
  routes are updated in place (PUT) instead of being deleted and created.
* Removing or renaming an exit deletes all of its routes; the run logs a
  warning with their number before doing so.
* Routes created by versions before 3.0.0 have no tag. They belong to the
  exit that uses their routing peer and get the tag the first time they are
  updated. Until then, replacing that peer means deleting and re-creating
  them - to avoid it, change `groups` or `metric` first, and the peer after.
* The same client must not be in the groups of two exits that route the
  same network: it would receive two overlapping routes.

Route changes are heavy on a self-hosted NetBird management service, so
creations, updates and deletions follow the same rules (`netbird.changes`):
they are sequential by default, with a pause after each one, and a failed
request is handled as: sleep -> probe the API -> second attempt -> if it
still fails, leave the change for the next run. The probe also tells whether
the failed request went through after all, so a timed-out creation is not
repeated into a duplicate. After `max_deferred` deferred changes, or once the
probe finds the API unavailable, nothing else is changed in that run.

Deferred changes do not make the run fail. A request the API rejects with an
HTTP 4xx (bad token, invalid group id) is not retried and does fail the run.

With the defaults the first full population is slow: one route per `pause`
at best. Raise `netbird.changes.threads` or lower `pause` for it if the
management service can take the load.

## Requirements

* Python 3.9+ (3.10+ to run the tests)
* `requests`, `pyyaml`, `netaddr`
* netbird target: a Management API token and a routing peer
* wireguard target: root and `iproute2` on the host with the interface

## Installation

```bash
git clone https://github.com/fb929/asn-route-sync.git /opt/asn-route-sync
pip install requests pyyaml netaddr
```

On AlmaLinux 10 the distribution packages can be used instead of pip, see
`requirements.almalinux10`.

## Configuration

Copy `config.example.yaml` to `.config.yaml` next to the script and edit it.
`config.example.yaml` is the reference for every key and its default.

The config is looked up in this order (the first existing file wins), unless
`--config` is given:

1. `~/.asn_route_sync.yaml`
2. `./.config.yaml`
3. `.config.yaml` next to the script

The whole config is validated before any request is made. Unknown keys are
reported with a warning and ignored.

Minimal NetBird config:

```yaml
target: netbird
asns: [AS15169, AS62041]
netbird:
  api_url: https://netbird.example.com/api
  token: YOUR_NETBIRD_TOKEN
  exits:
    - name: ams
      peer_id: YOUR_ROUTING_PEER_ID
      groups: [YOUR_DISTRIBUTION_GROUP_ID]
```

Minimal WireGuard config:

```yaml
target: wireguard
asns: [AS15169, AS62041]
exclude: [203.0.113.10/32]   # the tunnel endpoint
wireguard:
  file: /etc/wireguard/routes.txt
```

## Usage

```bash
python3 asn_route_sync.py --dry-run             # only print what would be changed
python3 asn_route_sync.py                       # sync the target from the config
python3 asn_route_sync.py --target wireguard    # override `target:`
python3 asn_route_sync.py --config /path/to/config.yaml
python3 asn_route_sync.py --version
```

The exit code is 0 on success and 1 on a fatal error or when any create /
update / delete operation failed. Logs go to stderr; every run begins with a
`started` line and ends with a `finished in <seconds>: <outcome>` line, so a
run without the closing line was killed or is still going.

A cron example is in the `cron` file.

## Tests

```bash
python3 -m unittest discover --start-directory tests --verbose
```

The tests cover the network-free parts: aggregation, source attribution, the
NetBird and WireGuard diffs, deletion retry logic and config validation.

## License

MIT
