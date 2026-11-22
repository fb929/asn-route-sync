"""
Unit tests for the network-free parts of asn_route_sync.py.

Run from the repository root:

    python3 -m unittest discover --start-directory tests --verbose
"""
import os
import sys
import unittest

import requests

from netaddr import IPNetwork, IPSet

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import asn_route_sync as ars  # noqa: E402 - needs the path tweak above


def nets(*cidrs):
    return [IPNetwork(cidr) for cidr in cidrs]


def strs(networks):
    return [str(net) for net in networks]


def managed_route(route_id, network):
    return {"id": route_id, "network": network, "description": f"{ars.NETBIRD_MARKER} route to {network}"}


def foreign_route(route_id, network):
    return {"id": route_id, "network": network, "description": "made by hand"}


class CommonSupernetTest(unittest.TestCase):
    def test_adjacent(self):
        a, b = nets("10.0.0.0/24", "10.0.1.0/24")
        self.assertEqual(str(ars.common_supernet(a, b)), "10.0.0.0/23")

    def test_nested_is_not_smaller_than_the_outer_network(self):
        a, b = nets("10.0.0.0/21", "10.0.1.0/24")
        self.assertEqual(str(ars.common_supernet(a, b)), "10.0.0.0/21")

    def test_distant(self):
        a, b = nets("10.0.0.0/24", "10.0.3.0/24")
        self.assertEqual(str(ars.common_supernet(a, b)), "10.0.0.0/22")

    def test_ipv6(self):
        a, b = nets("2001:db8::/33", "2001:db8:8000::/33")
        self.assertEqual(str(ars.common_supernet(a, b)), "2001:db8::/32")


class AggregateLossyTest(unittest.TestCase):
    def test_folds_when_fill_is_reached(self):
        # two /24 inside a /22 -> fill 0.5
        result = ars.aggregate_lossy(nets("10.0.0.0/24", "10.0.3.0/24"), 0.5)
        self.assertEqual(strs(result), ["10.0.0.0/22"])

    def test_keeps_apart_below_fill(self):
        result = ars.aggregate_lossy(nets("10.0.0.0/24", "10.0.3.0/24"), 0.75)
        self.assertEqual(strs(result), ["10.0.0.0/24", "10.0.3.0/24"])

    def test_min_fill_one_only_merges_exactly(self):
        result = ars.aggregate_lossy(nets("10.0.0.0/24", "10.0.1.0/24", "10.0.3.0/24"), 1)
        self.assertEqual(strs(result), ["10.0.0.0/23", "10.0.3.0/24"])

    def test_cascades_through_the_stack(self):
        # three of four /24 -> /22 at fill 0.75
        result = ars.aggregate_lossy(nets("10.0.0.0/24", "10.0.1.0/24", "10.0.3.0/24"), 0.75)
        self.assertEqual(strs(result), ["10.0.0.0/22"])

    def test_never_mixes_ip_versions(self):
        result = ars.aggregate_lossy(nets("10.0.0.0/24", "2001:db8::/32"), 0.0001)
        self.assertEqual(strs(result), ["10.0.0.0/24", "2001:db8::/32"])

    def test_result_is_disjoint_and_covers_the_input(self):
        source = nets("10.0.0.0/24", "10.0.2.0/23", "10.0.8.0/24", "10.1.0.0/16", "10.2.0.0/17",
                      "192.168.0.0/30", "192.168.0.8/30")
        result = ars.aggregate_lossy(source, 0.6)
        self.assertEqual(sum(net.size for net in result), IPSet(result).size)
        self.assertTrue(IPSet(source).issubset(IPSet(result)))


class ReduceNetworksTest(unittest.TestCase):
    def test_exact_merge_only(self):
        result = ars.reduce_networks(nets("10.0.1.0/24", "10.0.0.0/24", "10.0.0.0/25"), None, IPSet())
        self.assertEqual(strs(result), ["10.0.0.0/23"])

    def test_excludes_cut_a_hole(self):
        result = ars.reduce_networks(nets("10.0.0.0/23"), None, IPSet(["10.0.0.0/24"]))
        self.assertEqual(strs(result), ["10.0.1.0/24"])

    def test_excludes_apply_after_aggregation(self):
        result = ars.reduce_networks(nets("10.0.0.0/24", "10.0.3.0/24"), 0.5, IPSet(["10.0.1.0/24"]))
        self.assertEqual(strs(result), ["10.0.0.0/24", "10.0.2.0/23"])


class AttributeSourcesTest(unittest.TestCase):
    def test_aggregated_network_gets_every_source(self):
        raw = [("AS1", IPNetwork("10.0.0.0/24")), ("AS2", IPNetwork("10.0.1.0/24")),
               (ars.DNS_SOURCE, IPNetwork("10.0.1.7/32"))]
        result = ars.attribute_sources(nets("10.0.0.0/23"), raw)
        self.assertEqual(result, {"10.0.0.0/23": ["AS1", "AS2", ars.DNS_SOURCE]})

    def test_fragments_left_by_an_exclude(self):
        # 10.0.0.0/22 minus 10.0.1.0/24 leaves two fragments, both from AS1
        final = nets("10.0.0.0/24", "10.0.2.0/23")
        result = ars.attribute_sources(final, [("AS1", IPNetwork("10.0.0.0/22"))])
        self.assertEqual(result, {"10.0.0.0/24": ["AS1"], "10.0.2.0/23": ["AS1"]})

    def test_unrelated_prefix_is_not_attributed(self):
        final = nets("10.0.0.0/24", "10.0.2.0/24")
        raw = [("AS1", IPNetwork("10.0.0.0/24")), ("AS2", IPNetwork("10.0.2.0/24")),
               ("AS3", IPNetwork("10.0.1.0/24"))]
        result = ars.attribute_sources(final, raw)
        self.assertEqual(result, {"10.0.0.0/24": ["AS1"], "10.0.2.0/24": ["AS2"]})

    def test_ip_versions_do_not_cross(self):
        final = sorted(nets("10.0.0.0/24", "2001:db8::/32"))
        raw = [("AS4", IPNetwork("10.0.0.0/24")), ("AS6", IPNetwork("2001:db8::/48"))]
        result = ars.attribute_sources(final, raw)
        self.assertEqual(result, {"10.0.0.0/24": ["AS4"], "2001:db8::/32": ["AS6"]})


class PlanNetbirdTest(unittest.TestCase):
    def test_create_obsolete_duplicate_foreign(self):
        routes = [
            managed_route("keep", "10.0.0.0/24"),
            managed_route("dup", "10.0.0.0/24"),
            managed_route("old", "10.9.0.0/24"),
            foreign_route("hand", "10.0.1.0/24"),
            foreign_route("other", "172.16.0.0/12"),
        ]
        desired = {"10.0.0.0/24": ["AS1"], "10.0.1.0/24": ["AS1"], "10.0.2.0/24": ["AS2"]}
        plan = ars.plan_netbird(routes, desired)

        # 10.0.1.0/24 already has a (foreign) route, so it is not created again
        self.assertEqual(plan.to_create, ["10.0.2.0/24"])
        self.assertEqual([route["id"] for _, route in plan.obsolete], ["old"])
        self.assertEqual([route["id"] for _, route in plan.duplicates], ["dup"])
        self.assertEqual([(route["id"], reason) for _, route, reason in plan.to_delete],
                         [("old", "obsolete"), ("dup", "duplicate")])
        self.assertEqual(len(plan.managed), 3)
        self.assertEqual(len(plan.foreign), 2)
        self.assertEqual(plan.unique_networks, 4)

    def test_foreign_routes_are_never_deleted(self):
        plan = ars.plan_netbird([foreign_route("hand", "10.9.0.0/24")], {"10.0.0.0/24": ["AS1"]})
        self.assertEqual(plan.to_delete, [])

    def test_network_is_normalized(self):
        plan = ars.plan_netbird([managed_route("r1", "10.0.0.5/24")], {"10.0.0.0/24": ["AS1"]})
        self.assertEqual(plan.to_create, [])
        self.assertEqual(plan.to_delete, [])

    def test_routes_without_a_network_are_ignored(self):
        routes = [{"id": "dns", "domains": ["example.com"], "description": ars.NETBIRD_MARKER}]
        plan = ars.plan_netbird(routes, {"10.0.0.0/24": ["AS1"]})
        self.assertEqual(plan.to_create, ["10.0.0.0/24"])
        self.assertEqual(plan.to_delete, [])

    def test_missing_description_means_foreign(self):
        plan = ars.plan_netbird([{"id": "r1", "network": "10.9.0.0/24", "description": None}], {})
        self.assertEqual(len(plan.foreign), 1)
        self.assertEqual(plan.to_delete, [])


class RoutePayloadTest(unittest.TestCase):
    def setUp(self):
        self.nb = ars.NetbirdConfig(
            api_url="https://nb.example.com/api", token="t", peer_id="peer1",
            route=ars.NetbirdRouteConfig(groups=("g1", "g2"), metric=100, masquerade=False))

    def test_payload(self):
        payload = ars.route_payload("10.0.0.0/24", ["AS1", "AS2"], self.nb)
        self.assertEqual(payload, {
            "network": "10.0.0.0/24",
            "peer": "peer1",
            "network_id": "10.0.0.0-24",
            "enabled": True,
            "metric": 100,
            "groups": ["g1", "g2"],
            "description": f"{ars.NETBIRD_MARKER} route to 10.0.0.0/24 for AS1,AS2",
            "masquerade": False,
        })
        self.assertTrue(ars.is_managed(payload))

    def test_network_id_is_truncated(self):
        prefix = "2001:0db8:1234:5678:9abc:def0:1234:5678/128"
        payload = ars.route_payload(prefix, [], self.nb)
        self.assertEqual(len(payload["network_id"]), ars.NETBIRD_NETWORK_ID_MAX_LENGTH)
        self.assertTrue(payload["description"].endswith("for unknown"))


def http_error(status):
    response = requests.Response()
    response.status_code = status
    return requests.HTTPError(f"HTTP {status}", response=response)


class FakeClient:
    """
    Scripted NetBird client. `create_results` (by network) and
    `delete_results` (by route id) are queues of attempt outcomes: None for
    success or an error; the last entry repeats. `probes` is keyed by network
    or route id.
    """

    def __init__(self, create_results=None, delete_results=None, probes=None, routes=None):
        self.create_results = create_results or {}
        self.delete_results = delete_results or {}
        self.probes = probes or {}
        self.routes = routes or []
        self.create_calls = []
        self.delete_calls = []
        self.probe_calls = []

    @staticmethod
    def _next(queue):
        queue = queue or [None]
        return queue.pop(0) if len(queue) > 1 else queue[0]

    def list_routes(self):
        return self.routes

    def try_create_route(self, payload):
        self.create_calls.append(payload["network"])
        return self._next(self.create_results.get(payload["network"]))

    def try_delete_route(self, route_id):
        self.delete_calls.append(route_id)
        return self._next(self.delete_results.get(route_id))

    def probe_route(self, route_id):
        self.probe_calls.append(route_id)
        return self.probes.get(route_id, ars.PROBE_ROUTE_PRESENT)

    def probe_network(self, prefix):
        self.probe_calls.append(prefix)
        return self.probes.get(prefix, ars.PROBE_ROUTE_GONE)


class RouteChangerTestCase(unittest.TestCase):
    def make(self, client, dry_run=False, **overrides):
        self.sleeps = []
        cfg = ars.NetbirdChangesConfig(**overrides)
        return ars.RouteChanger(client, cfg, dry_run, sleep=self.sleeps.append)

    @staticmethod
    def deletion(route_id):
        return ("10.9.0.0/24", {"id": route_id}, "obsolete")

    @staticmethod
    def creation(prefix):
        return (prefix, {"network": prefix})


class RouteChangerDeleteTest(RouteChangerTestCase):
    def test_first_attempt_succeeds(self):
        client = FakeClient()
        changer = self.make(client, pause=0.5)
        self.assertEqual(changer.delete(self.deletion("r1")), ars.CHANGE_DONE)
        self.assertEqual(client.delete_calls, ["r1"])
        self.assertEqual(client.probe_calls, [])
        self.assertEqual(self.sleeps, [0.5])

    def test_pause_can_be_disabled(self):
        changer = self.make(FakeClient(), pause=0.0)
        changer.delete(self.deletion("r1"))
        self.assertEqual(self.sleeps, [])

    def test_dry_run_touches_nothing(self):
        client = FakeClient()
        changer = self.make(client, dry_run=True)
        self.assertEqual(changer.delete(self.deletion("r1")), ars.CHANGE_DONE)
        self.assertEqual(client.delete_calls, [])
        self.assertEqual(self.sleeps, [])

    def test_second_attempt_succeeds(self):
        client = FakeClient(delete_results={"r1": [RuntimeError("timeout"), None]})
        changer = self.make(client, retry_sleep=15, pause=0.5)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.delete(self.deletion("r1")), ars.CHANGE_DONE)
        self.assertEqual(client.delete_calls, ["r1", "r1"])
        self.assertEqual(client.probe_calls, ["r1"])
        self.assertEqual(self.sleeps, [15, 0.5])

    def test_probe_finds_the_route_gone(self):
        client = FakeClient(delete_results={"r1": [RuntimeError("timeout")]},
                            probes={"r1": ars.PROBE_ROUTE_GONE})
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.delete(self.deletion("r1")), ars.CHANGE_DONE)
        self.assertEqual(client.delete_calls, ["r1"])

    def test_unavailable_api_stops_all_further_changes(self):
        client = FakeClient(delete_results={"r1": [RuntimeError("timeout")]},
                            probes={"r1": ars.PROBE_API_UNAVAILABLE})
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.delete(self.deletion("r1")), ars.CHANGE_DEFERRED)
        self.assertEqual(client.delete_calls, ["r1"])
        # the next changes are deferred without a single request or sleep
        sleeps_before = list(self.sleeps)
        self.assertEqual(changer.delete(self.deletion("r2")), ars.CHANGE_DEFERRED)
        self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DEFERRED)
        self.assertEqual(client.delete_calls, ["r1"])
        self.assertEqual(client.create_calls, [])
        self.assertEqual(self.sleeps, sleeps_before)

    def test_second_failure_defers_but_keeps_going(self):
        client = FakeClient(delete_results={"r1": [RuntimeError("500")]})
        changer = self.make(client, max_deferred=5)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.delete(self.deletion("r1")), ars.CHANGE_DEFERRED)
        self.assertEqual(client.delete_calls, ["r1", "r1"])
        self.assertEqual(changer.delete(self.deletion("r2")), ars.CHANGE_DONE)

    def test_server_errors_are_retried(self):
        client = FakeClient(delete_results={"r1": [http_error(503), None]})
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.delete(self.deletion("r1")), ars.CHANGE_DONE)

    def test_rejected_request_is_raised_without_retry(self):
        client = FakeClient(delete_results={"r1": [http_error(403)]})
        changer = self.make(client)
        with self.assertRaises(requests.HTTPError):
            changer.delete(self.deletion("r1"))
        self.assertEqual(client.delete_calls, ["r1"])
        self.assertEqual(client.probe_calls, [])
        self.assertEqual(self.sleeps, [])


class RouteChangerCreateTest(RouteChangerTestCase):
    def test_first_attempt_succeeds(self):
        client = FakeClient()
        changer = self.make(client, pause=0.5)
        self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DONE)
        self.assertEqual(client.create_calls, ["10.0.0.0/24"])
        self.assertEqual(client.probe_calls, [])
        self.assertEqual(self.sleeps, [0.5])

    def test_dry_run_touches_nothing(self):
        client = FakeClient()
        changer = self.make(client, dry_run=True)
        self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DONE)
        self.assertEqual(client.create_calls, [])
        self.assertEqual(self.sleeps, [])

    def test_second_attempt_succeeds(self):
        client = FakeClient(create_results={"10.0.0.0/24": [RuntimeError("timeout"), None]})
        changer = self.make(client, retry_sleep=15, pause=0.5)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DONE)
        self.assertEqual(client.create_calls, ["10.0.0.0/24", "10.0.0.0/24"])
        self.assertEqual(client.probe_calls, ["10.0.0.0/24"])
        self.assertEqual(self.sleeps, [15, 0.5])

    def test_probe_finds_the_route_created_so_no_duplicate_is_made(self):
        client = FakeClient(create_results={"10.0.0.0/24": [RuntimeError("timeout")]},
                            probes={"10.0.0.0/24": ars.PROBE_ROUTE_PRESENT})
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DONE)
        self.assertEqual(client.create_calls, ["10.0.0.0/24"])

    def test_unavailable_api_defers(self):
        client = FakeClient(create_results={"10.0.0.0/24": [RuntimeError("timeout")]},
                            probes={"10.0.0.0/24": ars.PROBE_API_UNAVAILABLE})
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DEFERRED)
        self.assertEqual(client.create_calls, ["10.0.0.0/24"])

    def test_rejected_request_is_raised_without_retry(self):
        client = FakeClient(create_results={"10.0.0.0/24": [http_error(422)]})
        changer = self.make(client)
        with self.assertRaises(requests.HTTPError):
            changer.create(self.creation("10.0.0.0/24"))
        self.assertEqual(client.create_calls, ["10.0.0.0/24"])
        self.assertEqual(self.sleeps, [])

    def test_max_deferred_counts_creations_and_deletions_together(self):
        client = FakeClient(create_results={"10.0.0.0/24": [RuntimeError("500")]},
                            delete_results={"r1": [RuntimeError("500")]})
        changer = self.make(client, max_deferred=2)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DEFERRED)
            self.assertEqual(changer.delete(self.deletion("r1")), ars.CHANGE_DEFERRED)
        calls_before = (list(client.create_calls), list(client.delete_calls))
        self.assertEqual(changer.create(self.creation("10.0.1.0/24")), ars.CHANGE_DEFERRED)
        self.assertEqual(changer.delete(self.deletion("r2")), ars.CHANGE_DEFERRED)
        self.assertEqual((client.create_calls, client.delete_calls), calls_before)


class IsPermanentErrorTest(unittest.TestCase):
    def test_classification(self):
        for status in (400, 401, 403, 404, 422):
            self.assertTrue(ars.is_permanent_error(http_error(status)), status)
        for status in (408, 429, 500, 502, 503):
            self.assertFalse(ars.is_permanent_error(http_error(status)), status)
        self.assertFalse(ars.is_permanent_error(requests.ConnectionError("refused")))
        self.assertFalse(ars.is_permanent_error(requests.Timeout("slow")))


class SyncNetbirdTest(unittest.TestCase):
    def setUp(self):
        self.nb = ars.NetbirdConfig(
            api_url="https://nb.example.com/api", token="t", peer_id="peer1",
            route=ars.NetbirdRouteConfig(groups=("g1",)),
            changes=ars.NetbirdChangesConfig(pause=0.0, retry_sleep=0.0))
        self.routes = [managed_route("keep", "10.0.0.0/24"), managed_route("old", "10.9.0.0/24")]
        self.desired = {"10.0.0.0/24": ["AS1"], "10.0.2.0/24": ["AS2"]}

    def test_creates_and_deletes(self):
        client = FakeClient(routes=self.routes)
        self.assertEqual(ars.sync_netbird(self.nb, self.desired, False, client=client), 0)
        self.assertEqual(client.create_calls, ["10.0.2.0/24"])
        self.assertEqual(client.delete_calls, ["old"])

    def test_dry_run_changes_nothing(self):
        client = FakeClient(routes=self.routes)
        self.assertEqual(ars.sync_netbird(self.nb, self.desired, True, client=client), 0)
        self.assertEqual(client.create_calls, [])
        self.assertEqual(client.delete_calls, [])

    def test_rejected_creations_are_failures(self):
        client = FakeClient(routes=self.routes, create_results={"10.0.2.0/24": [http_error(422)]})
        with self.assertLogs(ars.log, level="ERROR"):
            self.assertEqual(ars.sync_netbird(self.nb, self.desired, False, client=client), 1)
        # a rejected creation does not stop the deletions
        self.assertEqual(client.delete_calls, ["old"])

    def test_deferred_changes_are_not_failures(self):
        client = FakeClient(routes=self.routes,
                            create_results={"10.0.2.0/24": [RuntimeError("timeout")]},
                            delete_results={"old": [RuntimeError("500")]})
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(ars.sync_netbird(self.nb, self.desired, False, client=client), 0)

    def test_dead_api_during_creation_skips_deletions(self):
        client = FakeClient(routes=self.routes,
                            create_results={"10.0.2.0/24": [RuntimeError("timeout")]},
                            probes={"10.0.2.0/24": ars.PROBE_API_UNAVAILABLE})
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(ars.sync_netbird(self.nb, self.desired, False, client=client), 0)
        self.assertEqual(client.delete_calls, [])

    def test_pause_applies_to_creations_and_deletions(self):
        nb = ars.NetbirdConfig(api_url="u", token="t", peer_id="p", route=self.nb.route,
                               changes=ars.NetbirdChangesConfig(pause=0.25))
        sleeps = []
        ars.sync_netbird(nb, self.desired, False, client=FakeClient(routes=self.routes), sleep=sleeps.append)
        self.assertEqual(sleeps, [0.25, 0.25])


class PlanWireguardTest(unittest.TestCase):
    def test_diff(self):
        managed = {"10.0.0.0/24", "10.0.1.0/24", "10.0.5.0/24"}
        wanted = {"10.0.0.0/24", "10.0.2.0/24", "10.0.3.0/24"}
        kernel = {"10.0.0.0/24", "10.0.1.0/24", "10.0.3.0/24", "192.168.0.0/24"}
        to_delete, to_add = ars.plan_wireguard(managed, wanted, kernel)
        # 10.0.5.0/24 is not in the kernel, 192.168.0.0/24 is foreign: neither is deleted
        self.assertEqual(to_delete, ["10.0.1.0/24"])
        self.assertEqual(to_add, ["10.0.2.0/24"])

    def test_sorted_numerically(self):
        _, to_add = ars.plan_wireguard(set(), {"10.0.10.0/24", "10.0.9.0/24", "2001:db8::/32"}, set())
        self.assertEqual(to_add, ["10.0.9.0/24", "10.0.10.0/24", "2001:db8::/32"])


class ParseConfigTest(unittest.TestCase):
    NETBIRD = {
        "target": "netbird",
        "asns": ["AS1"],
        "netbird": {"api_url": "https://nb.example.com/api/", "token": "t", "peer_id": "p",
                    "route": {"groups": ["g1"]}},
    }

    def assert_error(self, raw, fragment, target=None):
        with self.assertRaises(ars.SyncError) as ctx:
            ars.parse_config(raw, target)
        self.assertIn(fragment, str(ctx.exception))

    def test_minimal_wireguard(self):
        cfg = ars.parse_config({"target": "wireguard", "asns": [60068, "as212238", "AS60068"],
                                "wireguard": {"file": "/tmp/routes.txt"}})
        self.assertEqual(cfg.asns, ("AS212238", "AS60068"))
        self.assertEqual(cfg.wireguard, ars.WireguardConfig(file="/tmp/routes.txt"))
        self.assertIsNone(cfg.netbird)
        self.assertEqual(cfg.ripe, ars.RipeConfig())
        self.assertIsNone(cfg.min_fill)
        self.assertFalse(cfg.ipv4_only)

    def test_minimal_netbird_and_defaults(self):
        cfg = ars.parse_config(self.NETBIRD)
        self.assertEqual(cfg.netbird.api_url, "https://nb.example.com/api")
        self.assertEqual(cfg.netbird.route, ars.NetbirdRouteConfig(groups=("g1",), metric=9999, masquerade=True))
        self.assertEqual(cfg.netbird.changes, ars.NetbirdChangesConfig())
        self.assertIsNone(cfg.wireguard)

    def test_full_config(self):
        cfg = ars.parse_config({
            "target": "netbird", "asns": ["AS1"], "dns_names": ["example.com"],
            "exclude": ["10.0.0.5/8"], "ipv4_only": True, "aggregate": {"min_fill": 0.75},
            "ripe": {"threads": 2, "timeout": 10, "min_peers_seeing": 3, "fail_on_empty": True},
            "netbird": {"api_url": "u", "token": "t", "peer_id": "p",
                        "changes": {"threads": 2, "timeout": 5, "retry_sleep": 1, "max_deferred": 3, "pause": False},
                        "route": {"groups": ["g1", "g2"], "metric": 10, "masquerade": False}},
        })
        self.assertEqual(cfg.dns_names, ("example.com",))
        self.assertEqual(cfg.exclude, ("10.0.0.0/8",))
        self.assertTrue(cfg.ipv4_only)
        self.assertEqual(cfg.min_fill, 0.75)
        self.assertEqual(cfg.ripe, ars.RipeConfig(threads=2, timeout=10, min_peers_seeing=3, fail_on_empty=True))
        self.assertEqual(cfg.netbird.changes, ars.NetbirdChangesConfig(
            threads=2, timeout=5, retry_sleep=1, max_deferred=3, pause=0.0))
        self.assertEqual(cfg.netbird.route, ars.NetbirdRouteConfig(groups=("g1", "g2"), metric=10, masquerade=False))

    def test_target_override(self):
        raw = dict(self.NETBIRD, wireguard={"file": "/tmp/routes.txt"})
        cfg = ars.parse_config(raw, "wireguard")
        self.assertEqual(cfg.target, "wireguard")
        self.assertIsNone(cfg.netbird)

    def test_other_target_section_is_not_required(self):
        # a wireguard run must not fail because of missing netbird credentials
        cfg = ars.parse_config({"target": "wireguard", "asns": ["AS1"], "netbird": {"changes": {"threads": 5}},
                                "wireguard": {"file": "/tmp/routes.txt"}})
        self.assertIsNone(cfg.netbird)

    def test_bad_target(self):
        self.assert_error({"asns": ["AS1"]}, "target must be")
        self.assert_error({"target": "openvpn", "asns": ["AS1"]}, "target must be")

    def test_missing_netbird_keys(self):
        raw = {"target": "netbird", "asns": ["AS1"], "netbird": {"api_url": "u", "token": "t", "peer_id": "p"}}
        self.assert_error(raw, "missing netbird.route.groups")
        self.assert_error({"target": "netbird", "asns": ["AS1"]}, "missing netbird.")

    def test_old_top_level_route_is_reported(self):
        raw = {"target": "netbird", "asns": ["AS1"], "route": {"groups": ["g1"]},
               "netbird": {"api_url": "u", "token": "t", "peer_id": "p"}}
        with self.assertLogs(ars.log, level="WARNING") as logs:
            self.assert_error(raw, "missing netbird.route.groups")
        self.assertTrue(any("unknown key 'route'" in line for line in logs.output))

    def test_keys_of_the_old_layout_are_reported(self):
        raw = dict(self.NETBIRD, netbird=dict(self.NETBIRD["netbird"], threads=20, delete={"threads": 4}))
        with self.assertLogs(ars.log, level="WARNING") as logs:
            cfg = ars.parse_config(raw)
        self.assertTrue(any("unknown key 'netbird.threads'" in line for line in logs.output))
        self.assertTrue(any("unknown key 'netbird.delete'" in line for line in logs.output))
        # ignored keys leave the safe sequential default in place
        self.assertEqual(cfg.netbird.changes.threads, 1)

    def test_unknown_nested_key_is_a_warning_only(self):
        raw = dict(self.NETBIRD, ripe={"thread": 5})
        with self.assertLogs(ars.log, level="WARNING") as logs:
            cfg = ars.parse_config(raw)
        self.assertTrue(any("unknown key 'ripe.thread'" in line for line in logs.output))
        self.assertEqual(cfg.ripe.threads, 5)

    def test_known_config_gives_no_warnings(self):
        with self.assertNoLogs(ars.log, level="WARNING"):
            ars.parse_config(self.NETBIRD)

    def test_wireguard_file_is_required(self):
        self.assert_error({"target": "wireguard", "asns": ["AS1"]}, "missing wireguard.file")
        self.assert_error({"target": "wireguard", "asns": ["AS1"], "wireguard": {"interface": "wg1"}},
                          "missing wireguard.file")

    def test_nothing_to_sync(self):
        self.assert_error({"target": "wireguard", "wireguard": {"file": "/tmp/r"}}, "nothing to sync")

    def test_dns_names_alone_are_enough(self):
        cfg = ars.parse_config({"target": "wireguard", "dns_names": ["example.com"],
                                "wireguard": {"file": "/tmp/r"}})
        self.assertEqual(cfg.asns, ())

    def test_invalid_values(self):
        base = self.NETBIRD
        self.assert_error(dict(base, asns=["ASx"]), "invalid ASN")
        self.assert_error(dict(base, asns="AS1"), "asns must be a list")
        self.assert_error(dict(base, exclude=["10.0.0.0/33"]), "invalid network")
        self.assert_error(dict(base, ipv4_only="yes please"), "ipv4_only must be true or false")
        self.assert_error(dict(base, aggregate={"min_fill": 0}), "aggregate.min_fill")
        self.assert_error(dict(base, aggregate={"min_fill": 1.5}), "aggregate.min_fill")
        self.assert_error(dict(base, ripe={"threads": 0}), "ripe.threads must be at least 1")
        self.assert_error(dict(base, ripe={"threads": "many"}), "ripe.threads must be an integer")
        self.assert_error(dict(base, ripe={"threads": True}), "ripe.threads must be an integer")
        self.assert_error(dict(base, ripe=["threads"]), "ripe must be a mapping")
        self.assert_error(dict(base, netbird=dict(base["netbird"], route={"groups": "g1"})),
                          "netbird.route.groups must be a list")
        self.assert_error(dict(base, netbird=dict(base["netbird"], changes={"pause": -1})),
                          "netbird.changes.pause must not be negative")
        self.assert_error(dict(base, netbird=dict(base["netbird"], changes={"pause": "long"})),
                          "netbird.changes.pause must be a number")

    def test_pause_variants(self):
        def pause(value):
            raw = dict(self.NETBIRD, netbird=dict(self.NETBIRD["netbird"], changes={"pause": value}))
            return ars.parse_config(raw).netbird.changes.pause
        self.assertEqual(pause(None), 0.5)
        self.assertEqual(pause(True), 0.5)
        self.assertEqual(pause(False), 0.0)
        self.assertEqual(pause(0), 0.0)
        self.assertEqual(pause(2), 2.0)


class ExampleConfigTest(unittest.TestCase):
    def test_example_config_is_valid_for_both_targets(self):
        import yaml
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.example.yaml")
        with open(path) as fh:
            raw = yaml.safe_load(fh)
        with self.assertNoLogs(ars.log, level="WARNING"):
            for target in ars.TARGETS:
                self.assertEqual(ars.parse_config(raw, target).target, target)


if __name__ == "__main__":
    unittest.main()
