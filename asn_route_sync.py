#!/usr/bin/env python3
"""
Sync networks announced by a set of ASNs (via RIPEstat) plus resolved DNS
names into one of two targets:

  netbird   - create / delete routes through the NetBird API
  wireguard - keep a route file (one CIDR per line) in sync and add / delete
              kernel routes on the WireGuard interface

Target is selected with --target or `target:` in the config file.
The config reference lives in config.example.yaml.
"""
import argparse
import bisect
import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Optional, Tuple

import requests
import yaml
from netaddr import AddrFormatError, IPNetwork, IPSet, cidr_merge
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

__version__ = "1.0.0"

APP_NAME = "asn-route-sync"
TARGET_NETBIRD = "netbird"
TARGET_WIREGUARD = "wireguard"
TARGETS = (TARGET_NETBIRD, TARGET_WIREGUARD)

RIPE_ANNOUNCED_URL = "https://stat.ripe.net/data/announced-prefixes/data.json"
# Ownership marker: a NetBird route is managed by this script when its
# description starts with it. Do NOT change it without migrating the existing
# routes first - they would turn "foreign" and never be deleted again.
NETBIRD_MARKER = "Managed by RIPE sync:"
NETBIRD_TIMEOUT = 30
NETBIRD_NETWORK_ID_MAX_LENGTH = 40
WG_FILE_HEADER = f"# Managed by {APP_NAME} - do not edit by hand"
DNS_SOURCE = "dns_names"

# outcomes of a single route deletion
DELETE_DONE = "done"
DELETE_DEFERRED = "deferred"

# outcomes of the API probe made between two DELETE attempts
PROBE_ROUTE_PRESENT = "present"
PROBE_ROUTE_GONE = "gone"
PROBE_API_UNAVAILABLE = "unavailable"

log = logging.getLogger(APP_NAME)


class SyncError(Exception):
    """Fatal, user-facing error: printed without a traceback, exit code 1."""


# config {{
@dataclass(frozen=True)
class RipeConfig:
    threads: int = 5
    timeout: float = 30
    # RIPEstat defaults to 10, which hides regionally announced prefixes
    min_peers_seeing: int = 0
    # some registered ASNs legitimately originate nothing (e.g. AS11917
    # WhatsApp - its traffic is served from AS32934), so an empty answer with
    # status "ok" is only a warning unless the strict mode is requested
    fail_on_empty: bool = False


@dataclass(frozen=True)
class NetbirdDeleteConfig:
    # deletion is heavy on the management service, keep it (almost) sequential
    threads: int = 1
    timeout: float = 60
    retry_sleep: float = 15
    max_deferred: int = 5
    pause: float = 0.5


@dataclass(frozen=True)
class NetbirdRouteConfig:
    groups: Tuple[str, ...]
    metric: int = 9999
    masquerade: bool = True


@dataclass(frozen=True)
class NetbirdConfig:
    api_url: str
    token: str
    peer_id: str
    route: NetbirdRouteConfig
    threads: int = 20
    delete: NetbirdDeleteConfig = field(default_factory=NetbirdDeleteConfig)


@dataclass(frozen=True)
class WireguardConfig:
    file: str
    interface: str = "wg0"
    apply_routes: bool = True


@dataclass(frozen=True)
class Config:
    target: str
    asns: Tuple[str, ...] = ()
    dns_names: Tuple[str, ...] = ()
    exclude: Tuple[str, ...] = ()
    ipv4_only: bool = False
    min_fill: Optional[float] = None
    ripe: RipeConfig = field(default_factory=RipeConfig)
    # only the section of the selected target is parsed and set
    netbird: Optional[NetbirdConfig] = None
    wireguard: Optional[WireguardConfig] = None


# every known key; a nested dict describes a sub-section
CONFIG_SCHEMA = {
    'target': None,
    'asns': None,
    'dns_names': None,
    'exclude': None,
    'ipv4_only': None,
    'aggregate': {'min_fill': None},
    'ripe': {'threads': None, 'timeout': None, 'min_peers_seeing': None, 'fail_on_empty': None},
    'netbird': {
        'api_url': None,
        'token': None,
        'peer_id': None,
        'threads': None,
        'delete': {'threads': None, 'timeout': None, 'retry_sleep': None, 'max_deferred': None, 'pause': None},
        'route': {'groups': None, 'metric': None, 'masquerade': None},
    },
    'wireguard': {'file': None, 'interface': None, 'apply_routes': None},
}

REQUIRED = object()


def load_config_file(explicit_path=None):
    """
    Loads the first existing YAML config from the candidate list and returns
    the raw mapping. A config that exists but cannot be parsed is fatal:
    silently falling through to another file with a different ASN list would
    wipe the current routes.
    """
    script_name = os.path.basename(sys.argv[0]).split('.')[0]
    script_dir = os.path.dirname(os.path.abspath(__file__))
    if explicit_path:
        candidates = [explicit_path]
    else:
        candidates = [
            os.path.join(os.path.expanduser("~"), f".{script_name}.yaml"),
            os.path.join(os.getcwd(), '.config.yaml'),
            os.path.join(script_dir, '.config.yaml'),
        ]
    for config_file in candidates:
        if not os.path.isfile(config_file):
            continue
        try:
            with open(config_file, 'r') as fh:
                raw = yaml.safe_load(fh) or {}
        except (OSError, yaml.YAMLError) as e:
            raise SyncError(f"config: cannot load '{config_file}': {e}")
        if not isinstance(raw, dict):
            raise SyncError(f"config: '{config_file}' must contain a YAML mapping")
        log.info("config: using %s", config_file)
        return raw
    raise SyncError(f"config: no config file found in {candidates}")


def check_config_keys(mapping, schema, path=""):
    """
    Walks the raw config along CONFIG_SCHEMA: warns about every unknown key
    (typos and keys left at an outdated location are otherwise silently
    ignored) and makes sure every section is a mapping.
    """
    for key, value in mapping.items():
        key_path = f"{path}{key}"
        if key not in schema:
            log.warning("config: unknown key '%s' is ignored", key_path)
            continue
        sub_schema = schema[key]
        if sub_schema is None or value is None:
            continue
        if not isinstance(value, dict):
            raise SyncError(f"config: {key_path} must be a mapping")
        check_config_keys(value, sub_schema, f"{key_path}.")


def _section(mapping, key):
    """Returns a config sub-mapping, tolerating a missing or empty key."""
    return mapping.get(key) or {}


def _get(mapping, path, key, default):
    value = mapping.get(key)
    if value is None or value == "" or value == []:
        if default is REQUIRED:
            raise SyncError(f"config: missing {path}{key}")
        return None
    return value


def _number(mapping, path, key, default, cast, minimum):
    value = _get(mapping, path, key, default)
    if value is None:
        return default
    kind = "an integer" if cast is int else "a number"
    if isinstance(value, bool):
        raise SyncError(f"config: {path}{key} must be {kind}")
    try:
        number = cast(value)
    except (TypeError, ValueError):
        raise SyncError(f"config: {path}{key} must be {kind}")
    if minimum is not None and number < minimum:
        raise SyncError(f"config: {path}{key} must be at least {minimum}")
    return number


def _int(mapping, path, key, default=REQUIRED, minimum=None):
    return _number(mapping, path, key, default, int, minimum)


def _float(mapping, path, key, default=REQUIRED, minimum=None):
    return _number(mapping, path, key, default, float, minimum)


def _bool(mapping, path, key, default=REQUIRED):
    value = _get(mapping, path, key, default)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise SyncError(f"config: {path}{key} must be true or false")
    return value


def _str(mapping, path, key, default=REQUIRED):
    value = _get(mapping, path, key, default)
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        raise SyncError(f"config: {path}{key} must be a string")
    return str(value)


def _list(mapping, path, key, default=REQUIRED):
    """Returns a list of scalars; a missing optional key gives an empty list."""
    value = _get(mapping, path, key, default)
    if value is None:
        return []
    if not isinstance(value, list) or any(isinstance(item, (dict, list)) or item is None for item in value):
        raise SyncError(f"config: {path}{key} must be a list of values")
    return value


def _pause(mapping, path, key, default):
    """
    Optional pause setting: a number of seconds, false / 0 to disable it,
    true or a missing key for the default.
    """
    value = mapping.get(key)
    if value is None or value is True:
        return float(default)
    if value is False:
        return 0.0
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        raise SyncError(f"config: {path}{key} must be a number of seconds or false")
    if seconds < 0:
        raise SyncError(f"config: {path}{key} must not be negative")
    return seconds


def normalize_asn(asn):
    """60068, '60068', 'as60068' -> 'AS60068'."""
    digits = str(asn).strip().upper().removeprefix("AS")
    if not digits.isdigit():
        raise SyncError(f"config: invalid ASN '{asn}'")
    return f"AS{digits}"


def _parse_exclude(raw):
    excludes = []
    for item in _list(raw, "", 'exclude', None):
        try:
            excludes.append(str(IPNetwork(str(item)).cidr))
        except (AddrFormatError, ValueError):
            raise SyncError(f"config: invalid network '{item}' in exclude")
    return tuple(excludes)


def _parse_min_fill(raw):
    min_fill = _float(_section(raw, 'aggregate'), "aggregate.", 'min_fill', None)
    if min_fill is not None and not 0 < min_fill <= 1:
        raise SyncError("config: aggregate.min_fill must be within (0, 1]")
    return min_fill


def _parse_ripe(raw):
    ripe, path, defaults = _section(raw, 'ripe'), "ripe.", RipeConfig()
    return RipeConfig(
        threads=_int(ripe, path, 'threads', defaults.threads, minimum=1),
        timeout=_float(ripe, path, 'timeout', defaults.timeout, minimum=0),
        min_peers_seeing=_int(ripe, path, 'min_peers_seeing', defaults.min_peers_seeing, minimum=0),
        fail_on_empty=_bool(ripe, path, 'fail_on_empty', defaults.fail_on_empty),
    )


def _parse_netbird(raw):
    nb, path = _section(raw, 'netbird'), "netbird."

    delete, delete_path, delete_defaults = _section(nb, 'delete'), "netbird.delete.", NetbirdDeleteConfig()
    delete_cfg = NetbirdDeleteConfig(
        threads=_int(delete, delete_path, 'threads', delete_defaults.threads, minimum=1),
        timeout=_float(delete, delete_path, 'timeout', delete_defaults.timeout, minimum=0),
        retry_sleep=_float(delete, delete_path, 'retry_sleep', delete_defaults.retry_sleep, minimum=0),
        max_deferred=_int(delete, delete_path, 'max_deferred', delete_defaults.max_deferred, minimum=1),
        pause=_pause(delete, delete_path, 'pause', delete_defaults.pause),
    )

    route, route_path = _section(nb, 'route'), "netbird.route."
    route_cfg = NetbirdRouteConfig(
        groups=tuple(str(group) for group in _list(route, route_path, 'groups')),
        metric=_int(route, route_path, 'metric', NetbirdRouteConfig.metric),
        masquerade=_bool(route, route_path, 'masquerade', NetbirdRouteConfig.masquerade),
    )

    return NetbirdConfig(
        api_url=_str(nb, path, 'api_url').rstrip('/'),
        token=_str(nb, path, 'token'),
        peer_id=_str(nb, path, 'peer_id'),
        route=route_cfg,
        threads=_int(nb, path, 'threads', NetbirdConfig.threads, minimum=1),
        delete=delete_cfg,
    )


def _parse_wireguard(raw):
    wg, path = _section(raw, 'wireguard'), "wireguard."
    return WireguardConfig(
        file=_str(wg, path, 'file'),
        interface=_str(wg, path, 'interface', WireguardConfig.interface),
        apply_routes=_bool(wg, path, 'apply_routes', WireguardConfig.apply_routes),
    )


def parse_config(raw, target_override=None):
    """
    Turns the raw YAML mapping into a validated Config. Everything is checked
    here, before any network request is made; all defaults live in the
    dataclasses above.
    """
    check_config_keys(raw, CONFIG_SCHEMA)

    target = target_override or raw.get('target')
    if target not in TARGETS:
        raise SyncError("target must be 'netbird' or 'wireguard' (use --target or `target:` in config)")

    asns = tuple(sorted({normalize_asn(asn) for asn in _list(raw, "", 'asns', None)}))
    dns_names = tuple(str(name) for name in _list(raw, "", 'dns_names', None))
    if not asns and not dns_names:
        raise SyncError("config: nothing to sync, set asns and / or dns_names")

    return Config(
        target=target,
        asns=asns,
        dns_names=dns_names,
        exclude=_parse_exclude(raw),
        ipv4_only=_bool(raw, "", 'ipv4_only', Config.ipv4_only),
        min_fill=_parse_min_fill(raw),
        ripe=_parse_ripe(raw),
        netbird=_parse_netbird(raw) if target == TARGET_NETBIRD else None,
        wireguard=_parse_wireguard(raw) if target == TARGET_WIREGUARD else None,
    )
# }}


# helpers {{
def make_session(pool_size, headers=None, retries=4):
    """
    requests session with a connection pool sized for `pool_size` threads.

    retries > 0 enables transparent urllib3 retries; retries = 0 makes every
    request a single attempt, for callers that run their own retry logic.
    """
    session = requests.Session()
    if headers:
        session.headers.update(headers)
    if retries:
        # retries cover connection errors and 429/5xx for idempotent methods
        # only, so a POST is never replayed
        max_retries = Retry(total=retries, backoff_factor=1, status_forcelist=(429, 500, 502, 503, 504))
    else:
        max_retries = 0
    adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size, max_retries=max_retries)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def run_parallel(fn, items, max_workers):
    """Calls fn(item) in a thread pool. Returns (results, [(item, exception), ...])."""
    items = list(items)
    results, errors = [], []
    if not items:
        return results, errors
    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(items)))) as pool:
        futures = [(item, pool.submit(fn, item)) for item in items]
        for item, future in futures:
            try:
                results.append(future.result())
            except Exception as e:  # noqa: BLE001 - reported to the caller
                errors.append((item, e))
    return results, errors
# }}


# collecting prefixes {{
def fetch_asn_prefixes(session, asn, ripe):
    """Fetches prefixes originated by one ASN from the RIPEstat API."""
    response = session.get(
        RIPE_ANNOUNCED_URL,
        params={
            "resource": asn,
            "min_peers_seeing": ripe.min_peers_seeing,
            "sourceapp": APP_NAME,
        },
        timeout=ripe.timeout,
    )
    response.raise_for_status()
    payload = response.json()
    if payload.get("status") != "ok":
        raise RuntimeError(f"RIPEstat status is '{payload.get('status')}'")
    prefixes = [item["prefix"] for item in payload["data"]["prefixes"]]
    if not prefixes and ripe.fail_on_empty:
        raise RuntimeError("RIPEstat returned no prefixes")
    return asn, prefixes


def resolve_hostname(hostname):
    """Resolves a hostname to a list of unique IPs (v4 and v6)."""
    ips = []
    try:
        for info in socket.getaddrinfo(hostname, None):
            ip = info[4][0].split('%', 1)[0]  # strip IPv6 scope id
            if ip not in ips:
                ips.append(ip)
    except socket.gaierror as e:
        log.warning("dns: cannot resolve %s: %s", hostname, e)
    return ips


def collect_raw(cfg):
    """Returns [(source, IPNetwork), ...] for every configured ASN and DNS name."""
    session = make_session(cfg.ripe.threads)
    results, errors = run_parallel(
        lambda asn: fetch_asn_prefixes(session, asn, cfg.ripe), cfg.asns, cfg.ripe.threads)
    if errors:
        # a partial prefix list would make the sync DELETE the routes of
        # every ASN that failed to load - abort instead
        for asn, e in errors:
            log.error("ripe: error fetching prefixes for %s: %s", asn, e)
        raise SyncError("ripe: incomplete data, refusing to sync")

    raw = []
    for asn, prefixes in results:
        if prefixes:
            log.info("ripe: %s announces %d prefixes", asn, len(prefixes))
        else:
            log.warning("ripe: %s announces nothing - dead ASN? consider removing it from the config", asn)
        raw.extend((asn, IPNetwork(prefix).cidr) for prefix in prefixes)
    for hostname in cfg.dns_names:
        raw.extend((DNS_SOURCE, IPNetwork(ip)) for ip in resolve_hostname(hostname))

    if cfg.ipv4_only:
        raw = [(source, net) for source, net in raw if net.version == 4]
    return raw


def common_supernet(a, b):
    """
    Smallest CIDR containing both networks (same IP version).

    Deliberately not netaddr.spanning_cidr(): that one spans from the first
    address of the lower-sorted network to the last address of the
    higher-sorted one, so for nested input such as (10.0.0.0/21, 10.0.1.0/24)
    it returns 10.0.0.0/23 - SMALLER than its own argument.
    """
    first = min(a.first, b.first)
    last = max(a.last, b.last)
    width = 32 if a.version == 4 else 128
    prefixlen = width - (first ^ last).bit_length()
    return IPNetwork((first, prefixlen), version=a.version).cidr


def aggregate_lossy(networks, min_fill):
    """
    Folds neighbouring networks into their common supernet whenever that
    supernet would be filled by real prefixes to at least `min_fill` (0..1].
    This ADDS address space that was never announced, so only use it when
    routing a bit extra through the tunnel is acceptable.

    Single pass with a stack; every stack entry keeps fill >= min_fill, so an
    entry that turns out to be nested in a freshly built supernet is always
    absorbed and the result is guaranteed to be disjoint.
    """
    stack = []  # [(network, really_announced_addresses), ...]
    for net in cidr_merge(networks):
        real = net.size
        while stack and stack[-1][0].version == net.version:
            prev, prev_real = stack[-1]
            supernet = common_supernet(prev, net)
            if (prev_real + real) / supernet.size < min_fill:
                break
            stack.pop()
            net, real = supernet, prev_real + real
        stack.append((net, real))
    return [net for net, _ in stack]


def reduce_networks(networks, min_fill, excludes):
    """Exact merge -> optional lossy aggregation -> excludes. Returns a sorted, disjoint list."""
    merged = cidr_merge(networks)
    log.info("prefixes: %d raw -> %d after exact merge", len(networks), len(merged))

    if min_fill is not None:
        merged = aggregate_lossy(merged, min_fill)
        log.info("prefixes: %d after lossy aggregation (min_fill=%s)", len(merged), min_fill)

    if excludes:
        merged = (IPSet(merged) - excludes).iter_cidrs()
        log.info("prefixes: %d after excludes", len(merged))

    return sorted(merged)


def attribute_sources(final, raw):
    """
    Maps every final network to the sources whose prefixes overlap it.
    `final` is sorted and disjoint, and two CIDRs are either nested or
    disjoint, so for a raw prefix the candidates are: the final network
    containing its first address, plus any following final networks that
    start inside it (fragments left after excludes cut a hole in the prefix).
    """
    keys = [(net.version, net.first) for net in final]
    sources = [set() for _ in final]
    for source, net in raw:
        idx = bisect.bisect_right(keys, (net.version, net.first)) - 1
        if idx < 0 or final[idx].version != net.version or final[idx].last < net.first:
            idx += 1
        while idx < len(final) and final[idx].version == net.version and final[idx].first <= net.last:
            sources[idx].add(source)
            idx += 1
    return {str(net): sorted(found) for net, found in zip(final, sources)}


def build_desired(cfg):
    """Returns an ordered dict {prefix_str: [sources]} of networks that should be routed."""
    raw = collect_raw(cfg)
    final = reduce_networks([net for _, net in raw], cfg.min_fill, IPSet(cfg.exclude))
    if not final:
        raise SyncError("prefixes: nothing to route, refusing to sync an empty list")
    return attribute_sources(final, raw)
# }}


# netbird target {{
class NetbirdClient:
    """Thin wrapper around the NetBird routes API."""

    def __init__(self, nb):
        headers = {
            "Authorization": f"Token {nb.token}",
            "Content-Type": "application/json",
        }
        self._routes_url = f"{nb.api_url}/routes"
        self._delete_timeout = nb.delete.timeout
        self._session = make_session(nb.threads, headers=headers)
        # DELETE runs its own attempt -> sleep -> probe -> attempt sequence
        # (see RouteDeleter), so transparent urllib3 retries are switched off
        # for it: otherwise every "attempt" would silently be up to five requests
        self._delete_session = make_session(nb.delete.threads, headers=headers, retries=0)

    def list_routes(self):
        response = self._session.get(self._routes_url, timeout=NETBIRD_TIMEOUT)
        response.raise_for_status()
        return response.json()

    def create_route(self, payload):
        self._session.post(self._routes_url, json=payload, timeout=NETBIRD_TIMEOUT).raise_for_status()

    def try_delete_route(self, route_id):
        """Single DELETE attempt. Returns None on success, the error otherwise."""
        try:
            response = self._delete_session.delete(f"{self._routes_url}/{route_id}", timeout=self._delete_timeout)
            if response.status_code == 404:
                # already gone, e.g. an earlier attempt timed out on the
                # client side but was completed by the server
                return None
            response.raise_for_status()
        except requests.RequestException as e:
            return e
        return None

    def probe_route(self, route_id):
        """
        Cheap API availability check: fetches the very route that is about to
        be deleted. Besides "is the API alive" it also tells whether the
        failed DELETE actually went through.
        """
        try:
            response = self._session.get(f"{self._routes_url}/{route_id}", timeout=NETBIRD_TIMEOUT)
        except requests.RequestException as e:
            log.warning("netbird: API probe failed: %s", e)
            return PROBE_API_UNAVAILABLE
        if response.status_code == 404:
            return PROBE_ROUTE_GONE
        if response.ok:
            return PROBE_ROUTE_PRESENT
        log.warning("netbird: API probe returned HTTP %d", response.status_code)
        return PROBE_API_UNAVAILABLE


@dataclass(frozen=True)
class NetbirdPlan:
    to_create: list   # [prefix, ...]
    obsolete: list    # [(prefix, route), ...] managed and no longer wanted
    duplicates: list  # [(prefix, route), ...] second and further managed routes of a wanted network
    managed: list     # [(prefix, route), ...] every route owned by this script
    foreign: list     # [(prefix, route), ...] everything else, never touched
    unique_networks: int

    @property
    def to_delete(self):
        """[(prefix, route, reason), ...]"""
        return ([(prefix, route, "obsolete") for prefix, route in self.obsolete]
                + [(prefix, route, "duplicate") for prefix, route in self.duplicates])


def is_managed(route):
    return (route.get("description") or "").startswith(NETBIRD_MARKER)


def plan_netbird(routes, desired):
    """
    Pure diff between the routes returned by the API and the desired prefixes.

    Several routes may share one network (HA groups, leftovers of failed or
    parallel runs), so all of them are kept instead of a {network: route} dict.
    A wanted network that already has a route - even a foreign one - is not
    created again.
    """
    existing = [
        (str(IPNetwork(route["network"]).cidr), route)
        for route in routes if route.get("network")
    ]
    existing_networks = {prefix for prefix, _ in existing}
    managed = [(prefix, route) for prefix, route in existing if is_managed(route)]
    foreign = [(prefix, route) for prefix, route in existing if not is_managed(route)]

    obsolete, duplicates, kept = [], [], set()
    for prefix, route in managed:
        if prefix not in desired:
            obsolete.append((prefix, route))
        elif prefix in kept:
            duplicates.append((prefix, route))
        else:
            kept.add(prefix)

    return NetbirdPlan(
        to_create=[prefix for prefix in desired if prefix not in existing_networks],
        obsolete=obsolete,
        duplicates=duplicates,
        managed=managed,
        foreign=foreign,
        unique_networks=len(existing_networks),
    )


def route_payload(prefix, sources, nb):
    """Request body for creating one NetBird route."""
    return {
        "network": prefix,
        "peer": nb.peer_id,
        "network_id": prefix.replace("/", "-")[:NETBIRD_NETWORK_ID_MAX_LENGTH],
        "enabled": True,
        "metric": nb.route.metric,
        "groups": list(nb.route.groups),
        "description": f"{NETBIRD_MARKER} route to {prefix} for {','.join(sources) or 'unknown'}",
        "masquerade": nb.route.masquerade,
    }


class RouteDeleter:
    """
    Deletes routes one by one: DELETE -> sleep -> API probe -> DELETE; a route
    that still cannot be deleted is deferred to the next run. Safe to call
    from several threads.
    """

    def __init__(self, client, delete_cfg, dry_run, sleep=None):
        self._client = client
        self._cfg = delete_cfg
        self._dry_run = dry_run
        self._sleep = sleep or time.sleep
        # set once the API is considered unusable for deletions in this run;
        # every deletion that has not started yet is deferred without a
        # request, so a dead or overloaded API does not cost (timeout + sleep)
        # per route
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._deferred = 0

    def delete(self, item):
        """item is (prefix, route, reason). Returns DELETE_DONE or DELETE_DEFERRED."""
        prefix, route, reason = item
        if self._stop.is_set():
            return DELETE_DEFERRED
        log.info("netbird: deleting %s route %s (%s)", reason, prefix, route['id'])
        if self._dry_run:
            return DELETE_DONE
        outcome = self._delete_with_retry(prefix, route)
        # no point in pausing once deletions are stopped: whatever is left
        # in the queue is skipped without touching the API
        if self._cfg.pause and not self._stop.is_set():
            # lets the management service push the update to peers
            self._sleep(self._cfg.pause)
        return outcome

    def _delete_with_retry(self, prefix, route):
        route_id = route['id']

        error = self._client.try_delete_route(route_id)
        if error is None:
            return DELETE_DONE
        log.warning("netbird: deleting route %s (%s) failed: %s - retrying in %gs",
                    prefix, route_id, error, self._cfg.retry_sleep)
        self._sleep(self._cfg.retry_sleep)

        if self._stop.is_set():
            # another thread has found the API unusable in the meantime
            return DELETE_DEFERRED
        probe = self._client.probe_route(route_id)
        if probe == PROBE_ROUTE_GONE:
            log.info("netbird: route %s (%s) is already gone, the first DELETE went through", prefix, route_id)
            return DELETE_DONE
        if probe == PROBE_API_UNAVAILABLE:
            self._stop.set()
            return self._defer(prefix, route_id, "API is unavailable")

        error = self._client.try_delete_route(route_id)
        if error is None:
            return DELETE_DONE
        return self._defer(prefix, route_id, f"second attempt failed: {error}")

    def _defer(self, prefix, route_id, why):
        log.warning("netbird: deleting route %s (%s) deferred to the next run: %s", prefix, route_id, why)
        with self._lock:
            self._deferred += 1
            if self._deferred >= self._cfg.max_deferred and not self._stop.is_set():
                log.warning("netbird: %d deletions deferred, not deleting anything else in this run",
                            self._deferred)
                self._stop.set()
        return DELETE_DEFERRED


def sync_netbird(nb, desired, dry_run, client=None):
    """Returns the number of failed API operations."""
    client = client or NetbirdClient(nb)

    plan = plan_netbird(client.list_routes(), desired)
    log.info("netbird: %d existing routes: %d managed by this script, %d foreign, %d unique networks",
             len(plan.managed) + len(plan.foreign), len(plan.managed), len(plan.foreign), plan.unique_networks)
    for prefix, route in plan.foreign[:5]:
        # foreign routes are never touched; show a few so leftovers of an
        # older script version (different description) are easy to recognise
        log.info("netbird: foreign route sample: %s | %r", prefix, route.get("description"))
    log.info("netbird: %d to create, %d obsolete + %d duplicate to delete",
             len(plan.to_create), len(plan.obsolete), len(plan.duplicates))

    def create_route(prefix):
        log.info("netbird: creating route %s", prefix)
        if not dry_run:
            client.create_route(route_payload(prefix, desired[prefix], nb))

    _, create_errors = run_parallel(create_route, plan.to_create, nb.threads)
    for prefix, e in create_errors:
        log.error("netbird: error creating route %s: %s", prefix, e)

    to_delete = plan.to_delete
    deleter = RouteDeleter(client, nb.delete, dry_run)
    delete_results, delete_errors = run_parallel(deleter.delete, to_delete, nb.delete.threads)
    for (prefix, route, _), e in delete_errors:
        log.error("netbird: error deleting route %s (%s): %s", prefix, route['id'], e)
    if to_delete:
        log.info("netbird: %d routes deleted, %d deferred to the next run, %d errors",
                 delete_results.count(DELETE_DONE), delete_results.count(DELETE_DEFERRED), len(delete_errors))

    # deferred deletions are not failures: the routes are still there, so the
    # next run finds them in the diff again and retries on its own
    return len(create_errors) + len(delete_errors)
# }}


# wireguard target {{
def read_route_file(path):
    """Reads CIDRs from the route file, skipping blanks and '#' comments."""
    networks = set()
    if not os.path.isfile(path):
        return networks
    with open(path, 'r') as fh:
        for line in fh:
            line = line.split('#', 1)[0].strip()
            if line:
                networks.add(str(IPNetwork(line).cidr))
    return networks


def write_route_file(path, networks):
    """Atomically rewrites the route file."""
    tmp_path = path + '.tmp'
    with open(tmp_path, 'w') as fh:
        fh.write(WG_FILE_HEADER + "\n")
        fh.writelines(network + "\n" for network in networks)
    os.replace(tmp_path, path)


def read_kernel_routes(interface):
    """
    Returns the set of CIDRs currently routed via `interface` (main table),
    or None when the interface is missing / down.
    """
    routes = set()
    for family in ("inet", "inet6"):
        result = subprocess.run(
            ["ip", "--json", "--family", family, "route", "show", "dev", interface],
            capture_output=True, text=True)
        if result.returncode != 0:
            log.warning("wireguard: cannot list routes on %s: %s", interface, result.stderr.strip())
            return None
        for entry in json.loads(result.stdout or "[]"):
            dst = entry.get("dst")
            if dst and dst != "default":
                routes.add(str(IPNetwork(dst).cidr))
    return routes


def apply_kernel_routes(interface, to_delete, to_add, dry_run):
    """Applies all changes with a single `ip --batch` call. Returns True on success."""
    commands = [f"route del {prefix} dev {interface}" for prefix in to_delete]
    commands += [f"route replace {prefix} dev {interface}" for prefix in to_add]
    for command in commands:
        log.info("wireguard: ip %s", command)
    if dry_run or not commands:
        return True
    # --force: keep going after a failed line, failures are reported on stderr
    result = subprocess.run(
        ["ip", "--force", "--batch", "-"],
        input="\n".join(commands) + "\n", capture_output=True, text=True)
    if result.returncode != 0:
        log.error("wireguard: some route changes failed:\n%s", result.stderr.strip())
    return result.returncode == 0


def plan_wireguard(managed, wanted, kernel):
    """
    Pure diff for the kernel routes. Returns (to_delete, to_add), both sorted.
    Additions are diffed against the kernel, deletions are limited to
    prefixes this script has written to the route file.
    """
    to_delete = sorted((managed - wanted) & kernel, key=IPNetwork)
    to_add = sorted(wanted - kernel, key=IPNetwork)
    return to_delete, to_add


def sync_wireguard(wg, desired, dry_run):
    """
    The file is the record of what this script manages; the kernel routing
    table is the record of what is actually applied. Additions are diffed
    against the kernel, so routes lost on an interface restart or after a
    failed `ip route` come back on the next run. Deletions are limited to
    prefixes from the file, so foreign routes on the interface are never touched.

    Returns the number of failed operations.
    """
    managed = read_route_file(wg.file)
    wanted = set(desired)
    failures = 0

    if wg.apply_routes:
        kernel = read_kernel_routes(wg.interface)
        if kernel is None:
            log.warning("wireguard: %s is unavailable, updating the route file only", wg.interface)
        else:
            to_delete, to_add = plan_wireguard(managed, wanted, kernel)
            log.info("wireguard: %d routes on %s, %d to add, %d to delete",
                     len(kernel), wg.interface, len(to_add), len(to_delete))
            if not apply_kernel_routes(wg.interface, to_delete, to_add, dry_run):
                failures += 1

    if managed != wanted:
        log.info("wireguard: %s: %d -> %d networks (+%d, -%d)",
                 wg.file, len(managed), len(wanted), len(wanted - managed), len(managed - wanted))
        if not dry_run:
            write_route_file(wg.file, sorted(wanted, key=IPNetwork))
    else:
        log.info("wireguard: %s is up to date (%d networks)", wg.file, len(managed))
    return failures
# }}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Sync RIPE-announced networks into NetBird or a WireGuard route file")
    parser.add_argument("--config", help="path to YAML config (default: ~/.<script>.yaml, ./.config.yaml, <script dir>/.config.yaml)")
    parser.add_argument("--target", choices=TARGETS, help="sync target (overrides `target:` from config)")
    parser.add_argument("--dry-run", action="store_true", help="only print what would be changed")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        stream=sys.stderr,
    )
    log.info("%s %s", APP_NAME, __version__)

    try:
        cfg = parse_config(load_config_file(args.config), args.target)

        desired = build_desired(cfg)
        log.info("prefixes: %d networks to route", len(desired))

        if cfg.target == TARGET_NETBIRD:
            failures = sync_netbird(cfg.netbird, desired, args.dry_run)
        else:
            failures = sync_wireguard(cfg.wireguard, desired, args.dry_run)
    except (SyncError, requests.RequestException) as e:
        log.error("%s", e)
        return 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
