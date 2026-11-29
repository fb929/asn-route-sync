#!/usr/bin/env python3
"""
Sync networks announced by a set of ASNs (via RIPEstat) plus resolved DNS
names into one of two targets:

  netbird   - create / update / delete routes through the NetBird API, for one
              or more exits (routing peer + distribution groups)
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
import re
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

__version__ = "3.1.1"

APP_NAME = "asn-route-sync"
TARGET_NETBIRD = "netbird"
TARGET_WIREGUARD = "wireguard"
TARGETS = (TARGET_NETBIRD, TARGET_WIREGUARD)

RIPE_ANNOUNCED_URL = "https://stat.ripe.net/data/announced-prefixes/data.json"
# Ownership marker: a NetBird route is managed by this script when its
# description starts with it. Do NOT change it without migrating the existing
# routes first - they would turn "foreign" and never be deleted again.
NETBIRD_MARKER = "Managed by RIPE sync:"
# The marker is followed by the exit the route belongs to: "... [ams] route to".
# Routes created before exits existed carry no tag; they are attributed to the
# exit that uses their routing peer.
NETBIRD_EXIT_TAG = re.compile(r"\s*\[([^\]]+)\]")
NETBIRD_EXIT_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,11}")
NETBIRD_TIMEOUT = 30
NETBIRD_NETWORK_ID_MAX_LENGTH = 40
WG_FILE_HEADER = f"# Managed by {APP_NAME} - do not edit by hand"
DNS_SOURCE = "dns_names"

# outcomes of a single route change (creation or deletion)
CHANGE_DONE = "done"
CHANGE_DEFERRED = "deferred"

# outcomes of the API probe made between two attempts of a change
PROBE_APPLIED = "applied"      # the first attempt went through after all
PROBE_PENDING = "pending"      # the API is alive, the change is still to be made
PROBE_API_UNAVAILABLE = "unavailable"

# HTTP 4xx answers that are worth a second attempt; every other 4xx means
# the request itself is wrong and repeating it cannot help
RETRYABLE_CLIENT_ERRORS = (408, 429)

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
class NetbirdChangesConfig:
    """Rules for every route change - creation and deletion alike."""
    # changes are heavy on the management service, keep them (almost) sequential
    threads: int = 1
    timeout: float = 60
    retry_sleep: float = 15
    max_deferred: int = 5
    pause: float = 0.5


@dataclass(frozen=True)
class NetbirdExitConfig:
    """One "routing peer + distribution groups" pair and what is routed through it."""
    name: str
    peer_id: str
    groups: Tuple[str, ...]
    asns: Tuple[str, ...] = ()
    dns_names: Tuple[str, ...] = ()
    metric: int = 9999
    masquerade: bool = True


@dataclass(frozen=True)
class NetbirdConfig:
    api_url: str
    token: str
    exits: Tuple[NetbirdExitConfig, ...]
    changes: NetbirdChangesConfig = field(default_factory=NetbirdChangesConfig)


@dataclass(frozen=True)
class WireguardConfig:
    file: str
    interface: str = "wg0"
    apply_routes: bool = True


@dataclass(frozen=True)
class Config:
    target: str
    # default source lists: all of wireguard, and every netbird exit that
    # has no list of its own
    asns: Tuple[str, ...] = ()
    dns_names: Tuple[str, ...] = ()
    exclude: Tuple[str, ...] = ()
    ipv4_only: bool = False
    min_fill: Optional[float] = None
    ripe: RipeConfig = field(default_factory=RipeConfig)
    # only the section of the selected target is parsed and set
    netbird: Optional[NetbirdConfig] = None
    wireguard: Optional[WireguardConfig] = None


# every known key; a nested dict describes a sub-section, a one-element list
# describes a list of such sub-sections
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
        'changes': {'threads': None, 'timeout': None, 'retry_sleep': None, 'max_deferred': None, 'pause': None},
        'route': {'metric': None, 'masquerade': None},
        'exits': [{
            'name': None, 'peer_id': None, 'groups': None, 'asns': None, 'dns_names': None,
            'metric': None, 'masquerade': None,
        }],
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
    ignored) and makes sure every section has the right shape.
    """
    for key, value in mapping.items():
        key_path = f"{path}{key}"
        if key not in schema:
            log.warning("config: unknown key '%s' is ignored", key_path)
            continue
        sub_schema = schema[key]
        if sub_schema is None or value is None:
            continue
        if isinstance(sub_schema, list):
            if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
                raise SyncError(f"config: {key_path} must be a list of mappings")
            for index, item in enumerate(value):
                check_config_keys(item, sub_schema[0], f"{key_path}[{index}].")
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


def _parse_asns(mapping, path):
    return tuple(sorted({normalize_asn(asn) for asn in _list(mapping, path, 'asns', None)}))


def _parse_dns_names(mapping, path):
    return tuple(str(name) for name in _list(mapping, path, 'dns_names', None))


def _parse_exit(item, path, default_asns, default_dns_names, default_metric, default_masquerade):
    name = _str(item, path, 'name')
    if not NETBIRD_EXIT_NAME.fullmatch(name):
        raise SyncError(f"config: {path}name '{name}' must be 1-12 characters of a-z, 0-9, '-' or '_', "
                        "starting with a letter or a digit")
    # an exit with its own source list routes exactly that; an exit without
    # one routes the top-level lists
    if 'asns' in item or 'dns_names' in item:
        asns, dns_names = _parse_asns(item, path), _parse_dns_names(item, path)
    else:
        asns, dns_names = default_asns, default_dns_names
    if not asns and not dns_names:
        raise SyncError(f"config: exit '{name}' has nothing to route, set asns and / or dns_names")
    return NetbirdExitConfig(
        name=name,
        peer_id=_str(item, path, 'peer_id'),
        groups=tuple(str(group) for group in _list(item, path, 'groups')),
        asns=asns,
        dns_names=dns_names,
        metric=_int(item, path, 'metric', default_metric),
        masquerade=_bool(item, path, 'masquerade', default_masquerade),
    )


def _parse_netbird(raw, default_asns, default_dns_names):
    nb, path = _section(raw, 'netbird'), "netbird."

    changes, changes_path, defaults = _section(nb, 'changes'), "netbird.changes.", NetbirdChangesConfig()
    changes_cfg = NetbirdChangesConfig(
        threads=_int(changes, changes_path, 'threads', defaults.threads, minimum=1),
        timeout=_float(changes, changes_path, 'timeout', defaults.timeout, minimum=0),
        retry_sleep=_float(changes, changes_path, 'retry_sleep', defaults.retry_sleep, minimum=0),
        max_deferred=_int(changes, changes_path, 'max_deferred', defaults.max_deferred, minimum=1),
        pause=_pause(changes, changes_path, 'pause', defaults.pause),
    )

    route, route_path = _section(nb, 'route'), "netbird.route."
    default_metric = _int(route, route_path, 'metric', NetbirdExitConfig.metric)
    default_masquerade = _bool(route, route_path, 'masquerade', NetbirdExitConfig.masquerade)

    api_url = _str(nb, path, 'api_url').rstrip('/')
    token = _str(nb, path, 'token')
    if not nb.get('exits'):
        raise SyncError("config: missing netbird.exits")
    exits = tuple(
        _parse_exit(item, f"netbird.exits[{index}].", default_asns, default_dns_names,
                    default_metric, default_masquerade)
        for index, item in enumerate(nb['exits'])
    )
    for attribute, what in (('name', "name"), ('peer_id', "peer_id")):
        values = [getattr(exit_cfg, attribute) for exit_cfg in exits]
        repeated = sorted({value for value in values if values.count(value) > 1})
        if repeated:
            # two exits on one peer cannot both hold a route to the same
            # network; merge them into one exit with both groups instead
            raise SyncError(f"config: netbird.exits: {what} '{repeated[0]}' is used by more than one exit")

    return NetbirdConfig(api_url=api_url, token=token, exits=exits, changes=changes_cfg)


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

    asns = _parse_asns(raw, "")
    dns_names = _parse_dns_names(raw, "")
    # netbird exits may bring their own lists, so the top-level ones are
    # mandatory for wireguard only
    if target == TARGET_WIREGUARD and not asns and not dns_names:
        raise SyncError("config: nothing to sync, set asns and / or dns_names")

    return Config(
        target=target,
        asns=asns,
        dns_names=dns_names,
        exclude=_parse_exclude(raw),
        ipv4_only=_bool(raw, "", 'ipv4_only', Config.ipv4_only),
        min_fill=_parse_min_fill(raw),
        ripe=_parse_ripe(raw),
        netbird=_parse_netbird(raw, asns, dns_names) if target == TARGET_NETBIRD else None,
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


@dataclass(frozen=True)
class Prefixes:
    """Everything that was fetched, kept per source so exits can pick subsets."""
    by_asn: dict       # {"AS1": [IPNetwork, ...]}
    by_dns_name: dict  # {"example.com": [IPNetwork, ...]}

    def select(self, asns, dns_names):
        """Returns [(source, IPNetwork), ...] for the given sources."""
        raw = [(asn, net) for asn in asns for net in self.by_asn[asn]]
        raw.extend((DNS_SOURCE, net) for name in dns_names for net in self.by_dns_name[name])
        return raw


def collect_prefixes(cfg, asns, dns_names):
    """Fetches the prefixes of every given ASN and resolves every given DNS name, once."""
    session = make_session(cfg.ripe.threads)
    results, errors = run_parallel(
        lambda asn: fetch_asn_prefixes(session, asn, cfg.ripe), asns, cfg.ripe.threads)
    if errors:
        # a partial prefix list would make the sync DELETE the routes of
        # every ASN that failed to load - abort instead
        for asn, e in errors:
            log.error("ripe: error fetching prefixes for %s: %s", asn, e)
        raise SyncError("ripe: incomplete data, refusing to sync")

    def wanted(net):
        return net.version == 4 or not cfg.ipv4_only

    by_asn = {}
    for asn, prefixes in results:
        if prefixes:
            log.info("ripe: %s announces %d prefixes", asn, len(prefixes))
        else:
            log.warning("ripe: %s announces nothing - dead ASN? consider removing it from the config", asn)
        by_asn[asn] = [net for net in (IPNetwork(prefix).cidr for prefix in prefixes) if wanted(net)]
    by_dns_name = {
        hostname: [net for net in (IPNetwork(ip) for ip in resolve_hostname(hostname)) if wanted(net)]
        for hostname in dns_names
    }
    return Prefixes(by_asn=by_asn, by_dns_name=by_dns_name)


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


def reduce_networks(networks, min_fill, excludes, label="prefixes"):
    """Exact merge -> optional lossy aggregation -> excludes. Returns a sorted, disjoint list."""
    merged = cidr_merge(networks)
    log.info("%s: %d raw -> %d after exact merge", label, len(networks), len(merged))

    if min_fill is not None:
        merged = aggregate_lossy(merged, min_fill)
        log.info("%s: %d after lossy aggregation (min_fill=%s)", label, len(merged), min_fill)

    if excludes:
        merged = (IPSet(merged) - excludes).iter_cidrs()
        log.info("%s: %d after excludes", label, len(merged))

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


def build_desired(cfg, raw, label="prefixes"):
    """
    Reduces [(source, IPNetwork), ...] to an ordered dict {prefix_str: [sources]}
    of networks that should be routed.
    """
    final = reduce_networks([net for _, net in raw], cfg.min_fill, IPSet(cfg.exclude), label)
    if not final:
        raise SyncError(f"{label}: nothing to route, refusing to sync an empty list")
    log.info("%s: %d networks to route", label, len(final))
    return attribute_sources(final, raw)


def build_desired_by_exit(cfg):
    """
    Returns {exit_name: {prefix_str: [sources]}}. Every source is fetched
    once; merging, aggregation and excludes run per exit over its own
    sources, so an aggregated network never drags another exit's prefixes in.
    """
    exits = cfg.netbird.exits
    asns = sorted({asn for exit_cfg in exits for asn in exit_cfg.asns})
    dns_names = sorted({name for exit_cfg in exits for name in exit_cfg.dns_names})
    prefixes = collect_prefixes(cfg, asns, dns_names)
    return {
        exit_cfg.name: build_desired(cfg, prefixes.select(exit_cfg.asns, exit_cfg.dns_names),
                                     f"prefixes[{exit_cfg.name}]")
        for exit_cfg in exits
    }
# }}


# netbird target {{
def is_managed(route):
    return (route.get("description") or "").startswith(NETBIRD_MARKER)


def route_exit_tag(route):
    """Exit name from the description of a managed route, None for an untagged (legacy) one."""
    match = NETBIRD_EXIT_TAG.match((route.get("description") or "")[len(NETBIRD_MARKER):])
    return match.group(1) if match else None


def describe_route(prefix, route):
    """
    One-line summary of a route for the log. Network and description alone
    do not tell routes apart (several exit nodes are all "0.0.0.0/0" with no
    description), so id, routing peer and network_id are always shown.
    """
    if route.get("peer"):
        via = f"peer={route['peer']}"
    elif route.get("peer_groups"):
        via = f"peer_groups={','.join(route['peer_groups'])}"
    else:
        via = "peer=-"
    text = f"{prefix} | id={route.get('id') or '-'} {via} network_id={route.get('network_id') or '-'}"
    description = route.get("description")
    return f"{text} | {description!r}" if description else text


def route_groups(route):
    """Distribution group ids of a route as a set."""
    return {group["id"] if isinstance(group, dict) else group for group in route.get("groups") or []}


def route_differences(route, exit_cfg):
    """Names of the attributes in which an existing route differs from its exit's config."""
    differences = []
    if route.get("peer") != exit_cfg.peer_id:
        differences.append("peer")
    if route_groups(route) != set(exit_cfg.groups):
        differences.append("groups")
    if route.get("metric") != exit_cfg.metric:
        differences.append("metric")
    if bool(route.get("masquerade")) != exit_cfg.masquerade:
        differences.append("masquerade")
    return differences


def route_description(prefix, sources, exit_cfg):
    return f"{NETBIRD_MARKER} [{exit_cfg.name}] route to {prefix} for {','.join(sources) or 'unknown'}"


def route_payload(prefix, sources, exit_cfg):
    """Request body for creating one NetBird route."""
    return {
        "network": prefix,
        "peer": exit_cfg.peer_id,
        # NetBird joins routes that share network_id and network into one
        # highly available route, so the id must differ between exits
        "network_id": f"{exit_cfg.name}-{prefix.replace('/', '-')}"[:NETBIRD_NETWORK_ID_MAX_LENGTH],
        "enabled": True,
        "metric": exit_cfg.metric,
        "groups": list(exit_cfg.groups),
        "description": route_description(prefix, sources, exit_cfg),
        "masquerade": exit_cfg.masquerade,
    }


def update_payload(route, prefix, sources, exit_cfg):
    """
    Request body for bringing an existing route in line with its exit. PUT
    replaces the whole route, so everything the script does not manage is
    carried over from the route as it is now.
    """
    payload = route_payload(prefix, sources, exit_cfg)
    payload["network_id"] = route.get("network_id") or payload["network_id"]
    payload["enabled"] = route.get("enabled", True)
    payload["keep_route"] = bool(route.get("keep_route", False))
    for key in ("access_control_groups", "skip_auto_apply"):
        if route.get(key):
            payload[key] = route[key]
    return payload


class NetbirdClient:
    """Thin wrapper around the NetBird routes API."""

    def __init__(self, nb):
        headers = {
            "Authorization": f"Token {nb.token}",
            "Content-Type": "application/json",
        }
        self._routes_url = f"{nb.api_url}/routes"
        self._change_timeout = nb.changes.timeout
        # reads: transparent urllib3 retries are fine
        self._session = make_session(nb.changes.threads, headers=headers)
        # changes run their own attempt -> sleep -> probe -> attempt sequence
        # (see RouteChanger), so transparent urllib3 retries are switched off
        # for them: otherwise every "attempt" would silently be up to five requests
        self._change_session = make_session(nb.changes.threads, headers=headers, retries=0)

    def list_routes(self):
        response = self._session.get(self._routes_url, timeout=NETBIRD_TIMEOUT)
        response.raise_for_status()
        return response.json()

    def _try_change(self, method, url, payload=None, missing_is_fine=False):
        """Single attempt of a change. Returns None on success, the error otherwise."""
        try:
            response = self._change_session.request(method, url, json=payload, timeout=self._change_timeout)
            if missing_is_fine and response.status_code == 404:
                # already gone, e.g. an earlier attempt timed out on the
                # client side but was completed by the server
                return None
            response.raise_for_status()
        except requests.RequestException as e:
            return e
        return None

    def try_create_route(self, payload):
        return self._try_change("POST", self._routes_url, payload)

    def try_update_route(self, route_id, payload):
        return self._try_change("PUT", f"{self._routes_url}/{route_id}", payload)

    def try_delete_route(self, route_id):
        return self._try_change("DELETE", f"{self._routes_url}/{route_id}", missing_is_fine=True)

    def probe_routes(self):
        """
        API availability check after a failed POST: a route that was not
        created has no id to fetch, so the whole list is read. Returns the
        routes, or None when the API is unavailable.
        """
        try:
            return self.list_routes()
        except (requests.RequestException, ValueError) as e:
            log.warning("netbird: API probe failed: %s", e)
            return None

    def probe_route(self, route_id):
        """
        Cheap API availability check after a failed PUT / DELETE: fetches the
        very route that is being changed. Returns (available, route); the
        route is None when it does not exist.
        """
        try:
            response = self._session.get(f"{self._routes_url}/{route_id}", timeout=NETBIRD_TIMEOUT)
            if response.status_code == 404:
                return True, None
            if response.ok:
                return True, response.json()
        except (requests.RequestException, ValueError) as e:
            log.warning("netbird: API probe failed: %s", e)
            return False, None
        log.warning("netbird: API probe returned HTTP %d", response.status_code)
        return False, None


@dataclass(frozen=True)
class NetbirdPlan:
    to_create: list   # [(exit_cfg, prefix), ...]
    to_update: list   # [(exit_cfg, prefix, route), ...] kept routes that differ from their exit
    obsolete: list    # [(prefix, route), ...] managed, no longer wanted by their exit
    orphans: list     # [(prefix, route), ...] managed, but no configured exit owns them
    duplicates: list  # [(prefix, route), ...] second and further routes of one exit to one network
    blocked: list     # [(exit_cfg, prefix, route), ...] wanted, but a foreign route holds the peer + network
    managed: list     # [(prefix, route), ...] every route owned by this script
    foreign: list     # [(prefix, route), ...] everything else, never touched
    unique_networks: int

    @property
    def to_delete(self):
        """[(prefix, route, reason), ...]"""
        return ([(prefix, route, "obsolete") for prefix, route in self.obsolete]
                + [(prefix, route, "orphan") for prefix, route in self.orphans]
                + [(prefix, route, "duplicate") for prefix, route in self.duplicates])


def plan_netbird(routes, exits, desired_by_exit):
    """
    Pure diff between the routes returned by the API and what every exit
    wants. A route is identified by (exit, network): the exit comes from the
    tag in the description, or - for untagged routes created before exits
    existed - from the routing peer.

    Changing an exit's peer, groups, metric or masquerade therefore updates
    its tagged routes in place. Untagged routes follow their peer: once no
    exit uses it they are orphans, deleted and created anew.
    """
    exits_by_name = {exit_cfg.name: exit_cfg for exit_cfg in exits}
    exits_by_peer = {exit_cfg.peer_id: exit_cfg for exit_cfg in exits}

    existing = [
        (str(IPNetwork(route["network"]).cidr), route)
        for route in routes if route.get("network")
    ]
    managed = [(prefix, route) for prefix, route in existing if is_managed(route)]
    foreign = [(prefix, route) for prefix, route in existing if not is_managed(route)]

    obsolete, orphans, duplicates, kept = [], [], [], {}
    for prefix, route in managed:
        tag = route_exit_tag(route)
        exit_cfg = exits_by_name.get(tag) if tag is not None else exits_by_peer.get(route.get("peer"))
        if exit_cfg is None:
            orphans.append((prefix, route))
        elif prefix not in desired_by_exit[exit_cfg.name]:
            obsolete.append((prefix, route))
        elif (exit_cfg.name, prefix) in kept:
            duplicates.append((prefix, route))
        else:
            kept[(exit_cfg.name, prefix)] = route

    # NetBird refuses a second route to the same network on the same peer
    foreign_by_place = {(prefix, route.get("peer")): route for prefix, route in foreign}
    to_create, to_update, blocked = [], [], []
    for exit_cfg in exits:
        for prefix in desired_by_exit[exit_cfg.name]:
            route = kept.get((exit_cfg.name, prefix))
            if route is not None:
                if route_differences(route, exit_cfg):
                    to_update.append((exit_cfg, prefix, route))
            elif (prefix, exit_cfg.peer_id) in foreign_by_place:
                blocked.append((exit_cfg, prefix, foreign_by_place[(prefix, exit_cfg.peer_id)]))
            else:
                to_create.append((exit_cfg, prefix))

    return NetbirdPlan(
        to_create=to_create,
        to_update=to_update,
        obsolete=obsolete,
        orphans=orphans,
        duplicates=duplicates,
        blocked=blocked,
        managed=managed,
        foreign=foreign,
        unique_networks=len({prefix for prefix, _ in existing}),
    )


def is_permanent_error(error):
    """
    True for an HTTP 4xx answer (bad token, rejected payload, ...): the API is
    alive and has refused this very request, so a retry cannot succeed.
    """
    response = getattr(error, "response", None)
    status = getattr(response, "status_code", None)
    return status is not None and 400 <= status < 500 and status not in RETRYABLE_CLIENT_ERRORS


class RouteChanger:
    """
    Applies route changes - creations, updates and deletions - one by one
    under the same rules (`netbird.changes`): attempt -> sleep -> API probe ->
    second attempt; a change that still cannot be applied is deferred to the
    next run, where the diff finds it again. Safe to call from several threads.

    A request the API has refused for good (HTTP 4xx) is not retried and not
    deferred: it is raised, so the run is reported as failed.
    """

    def __init__(self, client, changes_cfg, dry_run, sleep=None):
        self._client = client
        self._cfg = changes_cfg
        self._dry_run = dry_run
        self._sleep = sleep or time.sleep
        # set once the API is considered unusable for changes in this run;
        # every change that has not started yet is deferred without a
        # request, so a dead or overloaded API does not cost (timeout + sleep)
        # per route
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._deferred = 0

    def create(self, item):
        """item is (exit_cfg, prefix, payload). Returns CHANGE_DONE or CHANGE_DEFERRED."""
        exit_cfg, prefix, payload = item

        def probe():
            # the failed POST may have been completed by the server, and
            # repeating it would leave a duplicate
            routes = self._client.probe_routes()
            if routes is None:
                return PROBE_API_UNAVAILABLE
            for route in routes:
                if (route.get("network") and is_managed(route) and route_exit_tag(route) == exit_cfg.name
                        and str(IPNetwork(route["network"]).cidr) == prefix):
                    return PROBE_APPLIED
            return PROBE_PENDING

        return self._change("creating", f"route [{exit_cfg.name}] {prefix}",
                            lambda: self._client.try_create_route(payload), probe)

    def update(self, item):
        """item is (exit_cfg, prefix, route, payload). Returns CHANGE_DONE or CHANGE_DEFERRED."""
        exit_cfg, prefix, route, payload = item
        route_id = route['id']

        def probe():
            available, current = self._client.probe_route(route_id)
            if not available:
                return PROBE_API_UNAVAILABLE
            if current is not None and not route_differences(current, exit_cfg):
                return PROBE_APPLIED
            return PROBE_PENDING

        what = f"route [{exit_cfg.name}] {prefix} ({route_id}): {', '.join(route_differences(route, exit_cfg))}"
        return self._change("updating", what, lambda: self._client.try_update_route(route_id, payload), probe)

    def delete(self, item):
        """item is (prefix, route, reason). Returns CHANGE_DONE or CHANGE_DEFERRED."""
        prefix, route, reason = item
        route_id = route['id']

        def probe():
            available, current = self._client.probe_route(route_id)
            if not available:
                return PROBE_API_UNAVAILABLE
            return PROBE_APPLIED if current is None else PROBE_PENDING

        return self._change("deleting", f"{reason} route {prefix} ({route_id})",
                            lambda: self._client.try_delete_route(route_id), probe)

    def _change(self, action, what, attempt, probe):
        if self._stop.is_set():
            return CHANGE_DEFERRED
        log.info("netbird: %s %s", action, what)
        if self._dry_run:
            return CHANGE_DONE
        outcome = self._attempt_with_retry(action, what, attempt, probe)
        # no point in pausing once changes are stopped: whatever is left in
        # the queue is skipped without touching the API
        if self._cfg.pause and not self._stop.is_set():
            # lets the management service push the update to peers
            self._sleep(self._cfg.pause)
        return outcome

    def _attempt_with_retry(self, action, what, attempt, probe):
        error = attempt()
        if error is None:
            return CHANGE_DONE
        if is_permanent_error(error):
            raise error
        log.warning("netbird: %s %s failed: %s - retrying in %gs", action, what, error, self._cfg.retry_sleep)
        self._sleep(self._cfg.retry_sleep)

        if self._stop.is_set():
            # another thread has found the API unusable in the meantime
            return CHANGE_DEFERRED
        state = probe()
        if state == PROBE_APPLIED:
            log.info("netbird: %s %s: the first attempt went through", action, what)
            return CHANGE_DONE
        if state == PROBE_API_UNAVAILABLE:
            self._stop.set()
            return self._defer(action, what, "API is unavailable")

        error = attempt()
        if error is None:
            return CHANGE_DONE
        if is_permanent_error(error):
            raise error
        return self._defer(action, what, f"second attempt failed: {error}")

    def _defer(self, action, what, why):
        log.warning("netbird: %s %s deferred to the next run: %s", action, what, why)
        with self._lock:
            self._deferred += 1
            if self._deferred >= self._cfg.max_deferred and not self._stop.is_set():
                log.warning("netbird: %d changes deferred, not changing anything else in this run",
                            self._deferred)
                self._stop.set()
        return CHANGE_DEFERRED


def sync_netbird(nb, desired_by_exit, dry_run, client=None, sleep=None):
    """Returns the number of failed API operations."""
    client = client or NetbirdClient(nb)

    plan = plan_netbird(client.list_routes(), nb.exits, desired_by_exit)
    log.info("netbird: %d existing routes: %d managed by this script, %d foreign, %d unique networks",
             len(plan.managed) + len(plan.foreign), len(plan.managed), len(plan.foreign), plan.unique_networks)
    for prefix, route in plan.foreign[:5]:
        # foreign routes are never touched; show a few so leftovers of an
        # older script version (different description) are easy to recognise
        log.info("netbird: foreign route sample: %s", describe_route(prefix, route))
    if plan.orphans:
        peers = sorted({str(route.get("peer")) for _, route in plan.orphans})
        log.warning("netbird: %d managed routes belong to no configured exit (routing peers: %s) "
                    "and are going to be deleted", len(plan.orphans), ", ".join(peers))
    for exit_cfg, prefix, route in plan.blocked[:5]:
        log.warning("netbird: route [%s] %s is not created: foreign route %s already serves it on the same peer",
                    exit_cfg.name, prefix, route.get("id"))
    to_delete = plan.to_delete
    log.info("netbird: %d to create, %d to update, %d obsolete + %d orphan + %d duplicate to delete, "
             "%d blocked by foreign routes",
             len(plan.to_create), len(plan.to_update), len(plan.obsolete), len(plan.orphans),
             len(plan.duplicates), len(plan.blocked))

    # one changer for all phases: the deferred counter and the "API is
    # unusable" stop flag are shared, so nothing else is attempted against
    # an API that an earlier phase has just found dead
    changer = RouteChanger(client, nb.changes, dry_run, sleep=sleep)
    failures = 0

    def run_phase(name, apply, items, describe):
        nonlocal failures
        results, errors = run_parallel(apply, items, nb.changes.threads)
        for item, e in errors:
            log.error("netbird: error %s route %s: %s", name[0], describe(item), e)
        if items:
            log.info("netbird: %d routes %s, %d deferred to the next run, %d errors",
                     results.count(CHANGE_DONE), name[1], results.count(CHANGE_DEFERRED), len(errors))
        failures += len(errors)

    run_phase(("creating", "created"), changer.create,
              [(exit_cfg, prefix, route_payload(prefix, desired_by_exit[exit_cfg.name][prefix], exit_cfg))
               for exit_cfg, prefix in plan.to_create],
              lambda item: f"[{item[0].name}] {item[1]}")
    run_phase(("updating", "updated"), changer.update,
              [(exit_cfg, prefix, route,
                update_payload(route, prefix, desired_by_exit[exit_cfg.name][prefix], exit_cfg))
               for exit_cfg, prefix, route in plan.to_update],
              lambda item: f"[{item[0].name}] {item[1]} ({item[2]['id']})")
    run_phase(("deleting", "deleted"), changer.delete, to_delete,
              lambda item: f"{item[0]} ({item[1]['id']})")

    # deferred changes are not failures: the next run finds them in the diff
    # again and retries on its own
    return failures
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


def run(args):
    """Does the whole sync. Returns True when any operation failed."""
    cfg = parse_config(load_config_file(args.config), args.target)

    if cfg.target == TARGET_NETBIRD:
        failures = sync_netbird(cfg.netbird, build_desired_by_exit(cfg), args.dry_run)
    else:
        prefixes = collect_prefixes(cfg, cfg.asns, cfg.dns_names)
        desired = build_desired(cfg, prefixes.select(cfg.asns, cfg.dns_names))
        failures = sync_wireguard(cfg.wireguard, desired, args.dry_run)
    return bool(failures)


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
    started = time.monotonic()
    log.info("%s %s started%s", APP_NAME, __version__, " (dry-run)" if args.dry_run else "")

    try:
        failed = run(args)
        outcome = "some route changes failed" if failed else "ok"
    except (SyncError, requests.RequestException) as e:
        log.error("%s", e)
        failed, outcome = True, "failed"
    except Exception:  # noqa: BLE001 - the run must not end without its closing line
        log.exception("unexpected error")
        failed, outcome = True, "crashed"

    # the closing line is written on every path, so a run that has no such
    # line in the log was killed or is still going
    log.log(logging.ERROR if failed else logging.INFO,
            "%s finished in %.1fs: %s", APP_NAME, time.monotonic() - started, outcome)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
