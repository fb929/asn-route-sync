# ASN Route Sync

Keeps routes in sync with the prefixes announced by a set of ASNs (taken from
[RIPEstat](https://stat.ripe.net/)) plus the addresses of resolved DNS names.

Two targets are supported:

* `netbird` - creates and deletes routes through the NetBird Management API
* `wireguard` - maintains a route file (one CIDR per line) and adds / deletes
  kernel routes on a WireGuard interface

## How it works

1. Fetch the announced prefixes of every configured ASN from RIPEstat and
   resolve `dns_names`. If any ASN fails to load, the run is aborted: a
   partial list would delete the routes of that ASN.
2. Merge the prefixes, optionally fold neighbours into supernets
   (`aggregate.min_fill`), then subtract `exclude`.
3. Diff the result against the target and apply only the difference.

Only routes owned by the script are ever deleted:

* **netbird** - a route is owned when its description starts with
  `Managed by RIPE sync:`. Other routes are left alone, and a network that
  already has a route (even a foreign one) is not created again. Attributes
  of existing routes (groups, metric, masquerade, peer) are not updated.
* **wireguard** - the route file is the record of what the script manages.
  Additions are diffed against the kernel routing table, so routes lost on an
  interface restart come back on the next run; deletions are limited to
  prefixes from the file.

Route changes are heavy on a self-hosted NetBird management service, so
creations and deletions follow the same rules (`netbird.changes`): they are
sequential by default, with a pause after each one, and a failed request is
handled as: sleep -> probe the API -> second attempt -> if it still fails,
leave the change for the next run. The probe also tells whether the failed
request went through after all, so a timed-out creation is not repeated into
a duplicate. After `max_deferred` deferred changes, or once the probe finds
the API unavailable, nothing else is changed in that run.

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
  peer_id: YOUR_ROUTING_PEER_ID
  route:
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
delete operation failed. Logs go to stderr.

A cron example is in the `cron` file.

## Tests

```bash
python3 -m unittest discover --start-directory tests --verbose
```

The tests cover the network-free parts: aggregation, source attribution, the
NetBird and WireGuard diffs, deletion retry logic and config validation.

## License

MIT
