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


AMS = ars.NetbirdExitConfig(name="ams", peer_id="peer-ams", groups=("g-ams",), asns=("AS1",))
TUR = ars.NetbirdExitConfig(name="tur", peer_id="peer-tur", groups=("g-tur",), asns=("AS1",))


def exit_route(route_id, network, exit_cfg=AMS, tagged=True, **overrides):
    """A managed route as the API returns it, in line with its exit unless overridden."""
    tag = f" [{exit_cfg.name}]" if tagged else ""
    route = {
        "id": route_id,
        "network": network,
        "network_id": network.replace("/", "-"),
        "description": f"{ars.NETBIRD_MARKER}{tag} route to {network} for AS1",
        "enabled": True,
        "peer": exit_cfg.peer_id,
        "groups": list(exit_cfg.groups),
        "metric": exit_cfg.metric,
        "masquerade": exit_cfg.masquerade,
        "keep_route": False,
    }
    route.update(overrides)
    return route


def foreign_route(route_id, network, peer="peer-other"):
    return {"id": route_id, "network": network, "description": "made by hand", "peer": peer,
            "groups": ["g-x"], "metric": 100, "masquerade": True}


def ids(items):
    """Route ids from plan entries of any shape (the route is the last dict in the tuple)."""
    return [next(part for part in reversed(item) if isinstance(part, dict))["id"] for item in items]


class RouteExitTagTest(unittest.TestCase):
    def test_tagged(self):
        self.assertEqual(ars.route_exit_tag(exit_route("r", "10.0.0.0/24", TUR)), "tur")

    def test_untagged(self):
        self.assertIsNone(ars.route_exit_tag(exit_route("r", "10.0.0.0/24", tagged=False)))

    def test_brackets_later_in_the_text_are_not_a_tag(self):
        route = {"description": f"{ars.NETBIRD_MARKER} route to 10.0.0.0/24 for [x]"}
        self.assertIsNone(ars.route_exit_tag(route))


class DescribeRouteTest(unittest.TestCase):
    def test_with_description(self):
        route = {"id": "r1", "peer": "p1", "network_id": "tur-exit", "description": "Turkey exit node"}
        self.assertEqual(ars.describe_route("0.0.0.0/0", route),
                         "0.0.0.0/0 | id=r1 peer=p1 network_id=tur-exit | 'Turkey exit node'")

    def test_without_description(self):
        for description in ("", None):
            route = {"id": "r1", "peer": "p1", "network_id": "exit", "description": description}
            self.assertEqual(ars.describe_route("0.0.0.0/0", route), "0.0.0.0/0 | id=r1 peer=p1 network_id=exit")

    def test_routes_with_the_same_network_are_told_apart(self):
        first = ars.describe_route("0.0.0.0/0", {"id": "r1", "peer": "p1", "network_id": "exit-1", "description": ""})
        second = ars.describe_route("0.0.0.0/0", {"id": "r2", "peer": "p2", "network_id": "exit-2", "description": ""})
        self.assertNotEqual(first, second)

    def test_peer_groups_instead_of_a_peer(self):
        route = {"id": "r1", "peer_groups": ["g1", "g2"], "network_id": "ha"}
        self.assertEqual(ars.describe_route("10.0.0.0/8", route), "10.0.0.0/8 | id=r1 peer_groups=g1,g2 network_id=ha")

    def test_missing_fields(self):
        self.assertEqual(ars.describe_route("10.0.0.0/8", {}), "10.0.0.0/8 | id=- peer=- network_id=-")


class RouteDifferencesTest(unittest.TestCase):
    def test_in_line(self):
        self.assertEqual(ars.route_differences(exit_route("r", "10.0.0.0/24"), AMS), [])

    def test_each_attribute(self):
        route = exit_route("r", "10.0.0.0/24", peer="p2", groups=["g2"], metric=1, masquerade=False)
        self.assertEqual(ars.route_differences(route, AMS), ["peer", "groups", "metric", "masquerade"])

    def test_group_order_and_object_form_do_not_matter(self):
        exit_cfg = ars.NetbirdExitConfig(name="x", peer_id="peer-ams", groups=("g1", "g2"))
        route = exit_route("r", "10.0.0.0/24", groups=[{"id": "g2", "name": "two"}, {"id": "g1"}])
        self.assertEqual(ars.route_differences(route, exit_cfg), [])

    def test_unmanaged_attributes_are_ignored(self):
        route = exit_route("r", "10.0.0.0/24", enabled=False, description=f"{ars.NETBIRD_MARKER} old text",
                           network_id="whatever")
        self.assertEqual(ars.route_differences(route, AMS), [])


class RoutePayloadTest(unittest.TestCase):
    def test_create_payload(self):
        exit_cfg = ars.NetbirdExitConfig(name="tur", peer_id="peer1", groups=("g1", "g2"), metric=100,
                                         masquerade=False)
        payload = ars.route_payload("10.0.0.0/24", ["AS1", "AS2"], exit_cfg)
        self.assertEqual(payload, {
            "network": "10.0.0.0/24",
            "peer": "peer1",
            "network_id": "tur-10.0.0.0-24",
            "enabled": True,
            "metric": 100,
            "groups": ["g1", "g2"],
            "description": f"{ars.NETBIRD_MARKER} [tur] route to 10.0.0.0/24 for AS1,AS2",
            "masquerade": False,
        })
        self.assertTrue(ars.is_managed(payload))
        self.assertEqual(ars.route_exit_tag(payload), "tur")
        self.assertEqual(ars.route_differences(payload, exit_cfg), [])

    def test_network_id_differs_between_exits(self):
        # the same network_id + network would make NetBird treat both as one HA route
        ams = ars.route_payload("10.0.0.0/24", [], AMS)["network_id"]
        tur = ars.route_payload("10.0.0.0/24", [], TUR)["network_id"]
        self.assertNotEqual(ams, tur)

    def test_network_id_is_truncated(self):
        prefix = "2001:0db8:1234:5678:9abc:def0:1234:5678/128"
        payload = ars.route_payload(prefix, [], AMS)
        self.assertEqual(len(payload["network_id"]), ars.NETBIRD_NETWORK_ID_MAX_LENGTH)
        self.assertTrue(payload["description"].endswith("for unknown"))

    def test_update_payload_keeps_what_the_script_does_not_manage(self):
        route = exit_route("r", "10.0.0.0/24", tagged=False, peer="old-peer", enabled=False, keep_route=True,
                           network_id="10.0.0.0-24", access_control_groups=["acl1"])
        payload = ars.update_payload(route, "10.0.0.0/24", ["AS1"], AMS)
        self.assertEqual(payload, {
            "network": "10.0.0.0/24",
            "peer": "peer-ams",
            "network_id": "10.0.0.0-24",
            "enabled": False,
            "metric": 9999,
            "groups": ["g-ams"],
            "description": f"{ars.NETBIRD_MARKER} [ams] route to 10.0.0.0/24 for AS1",
            "masquerade": True,
            "keep_route": True,
            "access_control_groups": ["acl1"],
        })

    def test_update_payload_always_sends_keep_route(self):
        route = exit_route("r", "10.0.0.0/24")
        del route["keep_route"]
        self.assertIs(ars.update_payload(route, "10.0.0.0/24", [], AMS)["keep_route"], False)


class PlanNetbirdTest(unittest.TestCase):
    EXITS = (AMS, TUR)

    def plan(self, routes, ams=(), tur=()):
        desired = {"ams": {prefix: ["AS1"] for prefix in ams}, "tur": {prefix: ["AS1"] for prefix in tur}}
        return ars.plan_netbird(routes, self.EXITS, desired)

    def test_same_network_is_created_for_every_exit(self):
        plan = self.plan([], ams=["10.0.0.0/24"], tur=["10.0.0.0/24"])
        self.assertEqual([(exit_cfg.name, prefix) for exit_cfg, prefix in plan.to_create],
                         [("ams", "10.0.0.0/24"), ("tur", "10.0.0.0/24")])

    def test_route_of_one_exit_does_not_satisfy_another(self):
        plan = self.plan([exit_route("a", "10.0.0.0/24", AMS)], ams=["10.0.0.0/24"], tur=["10.0.0.0/24"])
        self.assertEqual([(exit_cfg.name, prefix) for exit_cfg, prefix in plan.to_create], [("tur", "10.0.0.0/24")])
        self.assertEqual(plan.to_delete, [])
        self.assertEqual(plan.to_update, [])

    def test_obsolete_is_per_exit(self):
        routes = [exit_route("a", "10.0.0.0/24", AMS), exit_route("t", "10.0.0.0/24", TUR)]
        plan = self.plan(routes, ams=["10.0.0.0/24"], tur=["10.9.0.0/24"])
        self.assertEqual(ids(plan.obsolete), ["t"])
        self.assertEqual([(exit_cfg.name, prefix) for exit_cfg, prefix in plan.to_create], [("tur", "10.9.0.0/24")])

    def test_duplicates_are_per_exit(self):
        routes = [exit_route("a1", "10.0.0.0/24", AMS), exit_route("t1", "10.0.0.0/24", TUR),
                  exit_route("a2", "10.0.0.0/24", AMS)]
        plan = self.plan(routes, ams=["10.0.0.0/24"], tur=["10.0.0.0/24"])
        self.assertEqual(ids(plan.duplicates), ["a2"])
        self.assertEqual([(route["id"], reason) for _, route, reason in plan.to_delete], [("a2", "duplicate")])

    def test_untagged_route_belongs_to_the_exit_of_its_peer(self):
        routes = [exit_route("legacy", "10.0.0.0/24", AMS, tagged=False)]
        plan = self.plan(routes, ams=["10.0.0.0/24"], tur=["10.0.0.0/24"])
        self.assertEqual([(exit_cfg.name, prefix) for exit_cfg, prefix in plan.to_create], [("tur", "10.0.0.0/24")])
        # an untagged route in line with its exit is left as it is
        self.assertEqual(plan.to_update, [])
        self.assertEqual(plan.to_delete, [])

    def test_untagged_route_of_an_unknown_peer_is_an_orphan(self):
        routes = [exit_route("legacy", "10.0.0.0/24", AMS, tagged=False, peer="peer-gone")]
        plan = self.plan(routes, ams=["10.0.0.0/24"])
        self.assertEqual(ids(plan.orphans), ["legacy"])
        self.assertEqual([(route["id"], reason) for _, route, reason in plan.to_delete], [("legacy", "orphan")])
        self.assertEqual([(exit_cfg.name, prefix) for exit_cfg, prefix in plan.to_create], [("ams", "10.0.0.0/24")])

    def test_route_of_a_removed_exit_is_an_orphan(self):
        gone = ars.NetbirdExitConfig(name="fra", peer_id="peer-fra", groups=("g",))
        plan = self.plan([exit_route("f", "10.0.0.0/24", gone)], ams=["10.0.0.0/24"])
        self.assertEqual(ids(plan.orphans), ["f"])

    def test_changed_exit_updates_its_tagged_routes_in_place(self):
        # the tag wins over the peer: a new peer_id for "ams" is an update, not delete + create
        routes = [exit_route("a", "10.0.0.0/24", AMS, peer="peer-old", groups=["g-old"])]
        plan = self.plan(routes, ams=["10.0.0.0/24"])
        self.assertEqual(ids(plan.to_update), ["a"])
        self.assertEqual(plan.to_create, [])
        self.assertEqual(plan.to_delete, [])

    def test_foreign_routes_are_never_touched(self):
        plan = self.plan([foreign_route("hand", "10.9.0.0/24")], ams=["10.0.0.0/24"])
        self.assertEqual(plan.to_delete, [])
        self.assertEqual(plan.to_update, [])
        self.assertEqual(len(plan.foreign), 1)

    def test_foreign_route_on_the_same_peer_blocks_creation(self):
        routes = [foreign_route("hand", "10.0.0.0/24", peer="peer-ams")]
        plan = self.plan(routes, ams=["10.0.0.0/24"], tur=["10.0.0.0/24"])
        self.assertEqual([(exit_cfg.name, prefix) for exit_cfg, prefix, _ in plan.blocked], [("ams", "10.0.0.0/24")])
        self.assertEqual([(exit_cfg.name, prefix) for exit_cfg, prefix in plan.to_create], [("tur", "10.0.0.0/24")])

    def test_foreign_route_on_another_peer_does_not_block(self):
        plan = self.plan([foreign_route("hand", "10.0.0.0/24")], ams=["10.0.0.0/24"])
        self.assertEqual(len(plan.to_create), 1)
        self.assertEqual(plan.blocked, [])

    def test_network_is_normalized(self):
        plan = self.plan([exit_route("r1", "10.0.0.5/24", AMS)], ams=["10.0.0.0/24"])
        self.assertEqual(plan.to_create, [])
        self.assertEqual(plan.to_delete, [])

    def test_routes_without_a_network_are_ignored(self):
        routes = [{"id": "dns", "domains": ["example.com"], "description": ars.NETBIRD_MARKER}]
        plan = self.plan(routes, ams=["10.0.0.0/24"])
        self.assertEqual(len(plan.to_create), 1)
        self.assertEqual(plan.to_delete, [])

    def test_missing_description_means_foreign(self):
        plan = self.plan([{"id": "r1", "network": "10.9.0.0/24", "description": None}])
        self.assertEqual(len(plan.foreign), 1)
        self.assertEqual(plan.to_delete, [])


def http_error(status):
    response = requests.Response()
    response.status_code = status
    return requests.HTTPError(f"HTTP {status}", response=response)


class FakeClient:
    """
    Scripted NetBird client. `results` maps a network (creation) or a route id
    (update, deletion) to a queue of attempt outcomes: None for success or an
    error; the last entry repeats. A successful change is applied to `routes`,
    so probes see it. `api_down` makes every probe report an unavailable API.
    `lost_answers` lists keys whose first attempt is applied but still reported
    as failed (a request that timed out on the client side only).
    """

    def __init__(self, routes=None, results=None, api_down=False, lost_answers=()):
        self.routes = list(routes or [])
        self.results = results or {}
        self.api_down = api_down
        self.lost_answers = set(lost_answers)
        self.calls = []
        self.probe_calls = []

    def _attempt(self, kind, key, apply):
        self.calls.append((kind, key))
        if key in self.lost_answers:
            self.lost_answers.discard(key)
            apply()
            return RuntimeError("timeout")
        queue = self.results.get(key) or [None]
        error = queue.pop(0) if len(queue) > 1 else queue[0]
        if error is None:
            apply()
        return error

    def list_routes(self):
        return list(self.routes)

    def try_create_route(self, payload):
        return self._attempt("create", payload["network"],
                             lambda: self.routes.append(dict(payload, id=f"new-{len(self.routes)}")))

    def try_update_route(self, route_id, payload):
        def apply():
            self.routes = [dict(payload, id=route_id) if route["id"] == route_id else route for route in self.routes]
        return self._attempt("update", route_id, apply)

    def try_delete_route(self, route_id):
        def apply():
            self.routes = [route for route in self.routes if route["id"] != route_id]
        return self._attempt("delete", route_id, apply)

    def probe_routes(self):
        self.probe_calls.append("list")
        return None if self.api_down else list(self.routes)

    def probe_route(self, route_id):
        self.probe_calls.append(route_id)
        if self.api_down:
            return False, None
        return True, next((route for route in self.routes if route["id"] == route_id), None)

    def kinds(self, kind):
        return [key for call_kind, key in self.calls if call_kind == kind]


class RouteChangerTestCase(unittest.TestCase):
    def make(self, client, dry_run=False, **overrides):
        self.sleeps = []
        cfg = ars.NetbirdChangesConfig(**overrides)
        return ars.RouteChanger(client, cfg, dry_run, sleep=self.sleeps.append)

    @staticmethod
    def deletion(route):
        return (route["network"], route, "obsolete")

    @staticmethod
    def creation(prefix, exit_cfg=AMS):
        return (exit_cfg, prefix, ars.route_payload(prefix, ["AS1"], exit_cfg))

    @staticmethod
    def update(route, exit_cfg=AMS):
        return (exit_cfg, route["network"], route, ars.update_payload(route, route["network"], ["AS1"], exit_cfg))


class RouteChangerDeleteTest(RouteChangerTestCase):
    def setUp(self):
        self.r1 = exit_route("r1", "10.9.0.0/24")
        self.r2 = exit_route("r2", "10.9.1.0/24")

    def test_first_attempt_succeeds(self):
        client = FakeClient([self.r1])
        changer = self.make(client, pause=0.5)
        self.assertEqual(changer.delete(self.deletion(self.r1)), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [("delete", "r1")])
        self.assertEqual(client.probe_calls, [])
        self.assertEqual(self.sleeps, [0.5])

    def test_pause_can_be_disabled(self):
        changer = self.make(FakeClient([self.r1]), pause=0.0)
        changer.delete(self.deletion(self.r1))
        self.assertEqual(self.sleeps, [])

    def test_dry_run_touches_nothing(self):
        client = FakeClient([self.r1])
        changer = self.make(client, dry_run=True)
        self.assertEqual(changer.delete(self.deletion(self.r1)), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [])
        self.assertEqual(self.sleeps, [])

    def test_second_attempt_succeeds(self):
        client = FakeClient([self.r1], results={"r1": [RuntimeError("timeout"), None]})
        changer = self.make(client, retry_sleep=15, pause=0.5)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.delete(self.deletion(self.r1)), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [("delete", "r1"), ("delete", "r1")])
        self.assertEqual(client.probe_calls, ["r1"])
        self.assertEqual(self.sleeps, [15, 0.5])

    def test_probe_finds_the_route_gone(self):
        client = FakeClient([self.r1], lost_answers=["r1"])
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.delete(self.deletion(self.r1)), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [("delete", "r1")])

    def test_unavailable_api_stops_all_further_changes(self):
        client = FakeClient([self.r1, self.r2], results={"r1": [RuntimeError("timeout")]}, api_down=True)
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.delete(self.deletion(self.r1)), ars.CHANGE_DEFERRED)
        self.assertEqual(client.calls, [("delete", "r1")])
        # the next changes are deferred without a single request or sleep
        sleeps_before = list(self.sleeps)
        self.assertEqual(changer.delete(self.deletion(self.r2)), ars.CHANGE_DEFERRED)
        self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DEFERRED)
        self.assertEqual(changer.update(self.update(self.r2, TUR)), ars.CHANGE_DEFERRED)
        self.assertEqual(client.calls, [("delete", "r1")])
        self.assertEqual(self.sleeps, sleeps_before)

    def test_second_failure_defers_but_keeps_going(self):
        client = FakeClient([self.r1, self.r2], results={"r1": [RuntimeError("500")]})
        changer = self.make(client, max_deferred=5)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.delete(self.deletion(self.r1)), ars.CHANGE_DEFERRED)
        self.assertEqual(client.calls, [("delete", "r1"), ("delete", "r1")])
        self.assertEqual(changer.delete(self.deletion(self.r2)), ars.CHANGE_DONE)

    def test_server_errors_are_retried(self):
        client = FakeClient([self.r1], results={"r1": [http_error(503), None]})
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.delete(self.deletion(self.r1)), ars.CHANGE_DONE)

    def test_rejected_request_is_raised_without_retry(self):
        client = FakeClient([self.r1], results={"r1": [http_error(403)]})
        changer = self.make(client)
        with self.assertRaises(requests.HTTPError):
            changer.delete(self.deletion(self.r1))
        self.assertEqual(client.calls, [("delete", "r1")])
        self.assertEqual(client.probe_calls, [])
        self.assertEqual(self.sleeps, [])


class RouteChangerCreateTest(RouteChangerTestCase):
    def test_first_attempt_succeeds(self):
        client = FakeClient()
        changer = self.make(client, pause=0.5)
        self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [("create", "10.0.0.0/24")])
        self.assertEqual(client.probe_calls, [])
        self.assertEqual(self.sleeps, [0.5])

    def test_dry_run_touches_nothing(self):
        client = FakeClient()
        changer = self.make(client, dry_run=True)
        self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [])
        self.assertEqual(self.sleeps, [])

    def test_second_attempt_succeeds(self):
        client = FakeClient(results={"10.0.0.0/24": [RuntimeError("timeout"), None]})
        changer = self.make(client, retry_sleep=15, pause=0.5)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [("create", "10.0.0.0/24")] * 2)
        self.assertEqual(client.probe_calls, ["list"])
        self.assertEqual(self.sleeps, [15, 0.5])

    def test_probe_finds_the_route_created_so_no_duplicate_is_made(self):
        client = FakeClient(lost_answers=["10.0.0.0/24"])
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [("create", "10.0.0.0/24")])

    def test_route_of_another_exit_does_not_count_as_created(self):
        # "ams" already has the network; the failed creation for "tur" must be repeated
        client = FakeClient([exit_route("a", "10.0.0.0/24", AMS)],
                            results={"10.0.0.0/24": [RuntimeError("timeout"), None]})
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.create(self.creation("10.0.0.0/24", TUR)), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [("create", "10.0.0.0/24")] * 2)

    def test_unavailable_api_defers(self):
        client = FakeClient(results={"10.0.0.0/24": [RuntimeError("timeout")]}, api_down=True)
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.create(self.creation("10.0.0.0/24")), ars.CHANGE_DEFERRED)
        self.assertEqual(client.calls, [("create", "10.0.0.0/24")])

    def test_rejected_request_is_raised_without_retry(self):
        client = FakeClient(results={"10.0.0.0/24": [http_error(422)]})
        changer = self.make(client)
        with self.assertRaises(requests.HTTPError):
            changer.create(self.creation("10.0.0.0/24"))
        self.assertEqual(client.calls, [("create", "10.0.0.0/24")])
        self.assertEqual(self.sleeps, [])


class RouteChangerUpdateTest(RouteChangerTestCase):
    def setUp(self):
        self.stale = exit_route("r1", "10.0.0.0/24", AMS, peer="peer-old")

    def test_first_attempt_succeeds(self):
        client = FakeClient([self.stale])
        changer = self.make(client, pause=0.5)
        self.assertEqual(changer.update(self.update(self.stale)), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [("update", "r1")])
        self.assertEqual(client.routes[0]["peer"], "peer-ams")
        self.assertEqual(self.sleeps, [0.5])

    def test_dry_run_touches_nothing(self):
        client = FakeClient([self.stale])
        changer = self.make(client, dry_run=True)
        self.assertEqual(changer.update(self.update(self.stale)), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [])
        self.assertEqual(self.sleeps, [])

    def test_second_attempt_succeeds(self):
        client = FakeClient([self.stale], results={"r1": [RuntimeError("timeout"), None]})
        changer = self.make(client, retry_sleep=15, pause=0.5)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.update(self.update(self.stale)), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [("update", "r1")] * 2)
        self.assertEqual(client.probe_calls, ["r1"])
        self.assertEqual(self.sleeps, [15, 0.5])

    def test_probe_finds_the_route_already_updated(self):
        client = FakeClient([self.stale], lost_answers=["r1"])
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.update(self.update(self.stale)), ars.CHANGE_DONE)
        self.assertEqual(client.calls, [("update", "r1")])

    def test_unavailable_api_defers(self):
        client = FakeClient([self.stale], results={"r1": [RuntimeError("timeout")]}, api_down=True)
        changer = self.make(client)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.update(self.update(self.stale)), ars.CHANGE_DEFERRED)

    def test_rejected_request_is_raised_without_retry(self):
        client = FakeClient([self.stale], results={"r1": [http_error(422)]})
        changer = self.make(client)
        with self.assertRaises(requests.HTTPError):
            changer.update(self.update(self.stale))
        self.assertEqual(client.calls, [("update", "r1")])

    def test_max_deferred_counts_every_kind_of_change_together(self):
        other = exit_route("r2", "10.9.0.0/24")
        client = FakeClient([self.stale, other], results={"r1": [RuntimeError("500")], "r2": [RuntimeError("500")]})
        changer = self.make(client, max_deferred=2)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(changer.update(self.update(self.stale)), ars.CHANGE_DEFERRED)
            self.assertEqual(changer.delete(self.deletion(other)), ars.CHANGE_DEFERRED)
        calls_before = list(client.calls)
        self.assertEqual(changer.create(self.creation("10.0.1.0/24")), ars.CHANGE_DEFERRED)
        self.assertEqual(client.calls, calls_before)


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
        self.nb = ars.NetbirdConfig(api_url="https://nb.example.com/api", token="t", exits=(AMS, TUR),
                                    changes=ars.NetbirdChangesConfig(pause=0.0, retry_sleep=0.0))
        self.routes = [
            exit_route("keep", "10.0.0.0/24", AMS),
            exit_route("old", "10.9.0.0/24", AMS),
            exit_route("stale", "10.0.0.0/24", TUR, groups=["g-before"]),
        ]
        self.desired = {"ams": {"10.0.0.0/24": ["AS1"], "10.0.2.0/24": ["AS2"]},
                        "tur": {"10.0.0.0/24": ["AS1"]}}

    def test_creates_updates_and_deletes(self):
        client = FakeClient(self.routes)
        self.assertEqual(ars.sync_netbird(self.nb, self.desired, False, client=client), 0)
        self.assertEqual(client.calls, [("create", "10.0.2.0/24"), ("update", "stale"), ("delete", "old")])
        # a second run finds nothing left to do
        again = FakeClient(client.routes)
        self.assertEqual(ars.sync_netbird(self.nb, self.desired, False, client=again), 0)
        self.assertEqual(again.calls, [])

    def test_same_prefix_ends_up_on_both_exits(self):
        client = FakeClient()
        desired = {"ams": {"10.0.0.0/24": ["AS1"]}, "tur": {"10.0.0.0/24": ["AS1"]}}
        self.assertEqual(ars.sync_netbird(self.nb, desired, False, client=client), 0)
        created = sorted((route["peer"], tuple(route["groups"]), route["network_id"]) for route in client.routes)
        self.assertEqual(created, [("peer-ams", ("g-ams",), "ams-10.0.0.0-24"),
                                   ("peer-tur", ("g-tur",), "tur-10.0.0.0-24")])

    def test_dry_run_changes_nothing(self):
        client = FakeClient(self.routes)
        self.assertEqual(ars.sync_netbird(self.nb, self.desired, True, client=client), 0)
        self.assertEqual(client.calls, [])

    def test_rejected_changes_are_failures(self):
        client = FakeClient(self.routes, results={"10.0.2.0/24": [http_error(422)], "stale": [http_error(422)]})
        with self.assertLogs(ars.log, level="ERROR"):
            self.assertEqual(ars.sync_netbird(self.nb, self.desired, False, client=client), 2)
        # rejected changes do not stop the deletions
        self.assertEqual(client.kinds("delete"), ["old"])

    def test_deferred_changes_are_not_failures(self):
        failing = {key: [RuntimeError("500")] for key in ("10.0.2.0/24", "stale", "old")}
        client = FakeClient(self.routes, results=failing)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(ars.sync_netbird(self.nb, self.desired, False, client=client), 0)

    def test_dead_api_during_creation_skips_the_rest(self):
        client = FakeClient(self.routes, results={"10.0.2.0/24": [RuntimeError("timeout")]}, api_down=True)
        with self.assertLogs(ars.log, level="WARNING"):
            self.assertEqual(ars.sync_netbird(self.nb, self.desired, False, client=client), 0)
        self.assertEqual(client.calls, [("create", "10.0.2.0/24")])

    def test_pause_applies_to_every_change(self):
        nb = ars.NetbirdConfig(api_url="u", token="t", exits=(AMS, TUR),
                               changes=ars.NetbirdChangesConfig(pause=0.25))
        sleeps = []
        ars.sync_netbird(nb, self.desired, False, client=FakeClient(self.routes), sleep=sleeps.append)
        self.assertEqual(sleeps, [0.25, 0.25, 0.25])

    def test_orphans_are_announced(self):
        routes = [exit_route("legacy", "10.0.0.0/24", AMS, tagged=False, peer="peer-gone")]
        client = FakeClient(routes)
        with self.assertLogs(ars.log, level="WARNING") as logs:
            ars.sync_netbird(self.nb, {"ams": {"10.0.0.0/24": ["AS1"]}, "tur": {}}, True, client=client)
        self.assertTrue(any("belong to no configured exit" in line and "peer-gone" in line for line in logs.output))


class PrefixesTest(unittest.TestCase):
    def setUp(self):
        self.prefixes = ars.Prefixes(
            by_asn={"AS1": nets("10.0.0.0/24"), "AS2": nets("10.0.1.0/24")},
            by_dns_name={"a.example": nets("192.0.2.1/32"), "b.example": nets("192.0.2.2/32")})

    def test_select_picks_only_the_given_sources(self):
        raw = self.prefixes.select(["AS2"], ["b.example"])
        self.assertEqual([(source, str(net)) for source, net in raw],
                         [("AS2", "10.0.1.0/24"), (ars.DNS_SOURCE, "192.0.2.2/32")])

    def test_exits_are_reduced_separately(self):
        # together AS1 + AS2 merge into a /23; an exit with AS1 only must not get it
        cfg = ars.Config(target="netbird", min_fill=None)
        both = ars.build_desired(cfg, self.prefixes.select(["AS1", "AS2"], []), "prefixes[ams]")
        one = ars.build_desired(cfg, self.prefixes.select(["AS1"], []), "prefixes[tur]")
        self.assertEqual(both, {"10.0.0.0/23": ["AS1", "AS2"]})
        self.assertEqual(one, {"10.0.0.0/24": ["AS1"]})

    def test_empty_result_is_refused(self):
        cfg = ars.Config(target="netbird", exclude=("10.0.0.0/8",))
        with self.assertRaises(ars.SyncError) as ctx:
            ars.build_desired(cfg, self.prefixes.select(["AS1"], []), "prefixes[tur]")
        self.assertIn("prefixes[tur]: nothing to route", str(ctx.exception))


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
    EXIT = {"name": "ams", "peer_id": "p-ams", "groups": ["g-ams"]}
    NETBIRD = {
        "target": "netbird",
        "asns": ["AS1"],
        "netbird": {"api_url": "https://nb.example.com/api/", "token": "t", "exits": [EXIT]},
    }

    def assert_error(self, raw, fragment, target=None):
        with self.assertRaises(ars.SyncError) as ctx:
            ars.parse_config(raw, target)
        self.assertIn(fragment, str(ctx.exception))

    def with_netbird(self, **overrides):
        return dict(self.NETBIRD, netbird=dict(self.NETBIRD["netbird"], **overrides))

    def with_exits(self, *exits):
        return self.with_netbird(exits=list(exits))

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
        self.assertEqual(cfg.netbird.exits, (ars.NetbirdExitConfig(
            name="ams", peer_id="p-ams", groups=("g-ams",), asns=("AS1",), dns_names=(),
            metric=9999, masquerade=True),))
        self.assertEqual(cfg.netbird.changes, ars.NetbirdChangesConfig())
        self.assertIsNone(cfg.wireguard)

    def test_exit_without_sources_takes_the_top_level_lists(self):
        raw = dict(self.with_exits(self.EXIT), asns=["AS2", "AS1"], dns_names=["example.com"])
        exit_cfg = ars.parse_config(raw).netbird.exits[0]
        self.assertEqual(exit_cfg.asns, ("AS1", "AS2"))
        self.assertEqual(exit_cfg.dns_names, ("example.com",))

    def test_exit_with_own_sources_uses_only_them(self):
        raw = dict(self.with_exits(self.EXIT, {"name": "tur", "peer_id": "p-tur", "groups": ["g-tur"],
                                               "asns": ["as15169"]}),
                   asns=["AS1", "AS2"], dns_names=["example.com"])
        ams, tur = ars.parse_config(raw).netbird.exits
        self.assertEqual((ams.asns, ams.dns_names), (("AS1", "AS2"), ("example.com",)))
        # asns given, dns_names not: the exit does not inherit the top-level dns_names
        self.assertEqual((tur.asns, tur.dns_names), (("AS15169",), ()))

    def test_exit_with_dns_names_only(self):
        raw = self.with_exits(dict(self.EXIT, dns_names=["example.com"]))
        exit_cfg = ars.parse_config(raw).netbird.exits[0]
        self.assertEqual((exit_cfg.asns, exit_cfg.dns_names), ((), ("example.com",)))

    def test_top_level_sources_are_optional_when_every_exit_has_its_own(self):
        raw = self.with_exits(dict(self.EXIT, asns=["AS5"]))
        del raw["asns"]
        self.assertEqual(ars.parse_config(raw).netbird.exits[0].asns, ("AS5",))

    def test_exit_without_any_source_is_an_error(self):
        raw = self.with_exits(self.EXIT)
        del raw["asns"]
        self.assert_error(raw, "exit 'ams' has nothing to route")
        self.assert_error(self.with_exits(dict(self.EXIT, asns=[], dns_names=[])), "exit 'ams' has nothing to route")

    def test_route_defaults_and_per_exit_overrides(self):
        raw = self.with_netbird(route={"metric": 10, "masquerade": False},
                                exits=[self.EXIT, {"name": "tur", "peer_id": "p-tur", "groups": ["g"],
                                                   "metric": 20, "masquerade": True}])
        ams, tur = ars.parse_config(raw).netbird.exits
        self.assertEqual((ams.metric, ams.masquerade), (10, False))
        self.assertEqual((tur.metric, tur.masquerade), (20, True))

    def test_full_config(self):
        cfg = ars.parse_config({
            "target": "netbird", "asns": ["AS1"], "dns_names": ["example.com"],
            "exclude": ["10.0.0.5/8"], "ipv4_only": True, "aggregate": {"min_fill": 0.75},
            "ripe": {"threads": 2, "timeout": 10, "min_peers_seeing": 3, "fail_on_empty": True},
            "netbird": {"api_url": "u", "token": "t",
                        "changes": {"threads": 2, "timeout": 5, "retry_sleep": 1, "max_deferred": 3, "pause": False},
                        "route": {"metric": 10, "masquerade": False},
                        "exits": [{"name": "ams", "peer_id": "p", "groups": ["g1", "g2"]}]},
        })
        self.assertEqual(cfg.dns_names, ("example.com",))
        self.assertEqual(cfg.exclude, ("10.0.0.0/8",))
        self.assertTrue(cfg.ipv4_only)
        self.assertEqual(cfg.min_fill, 0.75)
        self.assertEqual(cfg.ripe, ars.RipeConfig(threads=2, timeout=10, min_peers_seeing=3, fail_on_empty=True))
        self.assertEqual(cfg.netbird.changes, ars.NetbirdChangesConfig(
            threads=2, timeout=5, retry_sleep=1, max_deferred=3, pause=0.0))
        self.assertEqual(cfg.netbird.exits[0].groups, ("g1", "g2"))

    def test_target_override(self):
        raw = dict(self.NETBIRD, wireguard={"file": "/tmp/routes.txt"})
        cfg = ars.parse_config(raw, "wireguard")
        self.assertEqual(cfg.target, "wireguard")
        self.assertIsNone(cfg.netbird)

    def test_other_target_section_is_not_required(self):
        # a wireguard run must not fail because of an incomplete netbird section
        cfg = ars.parse_config({"target": "wireguard", "asns": ["AS1"], "netbird": {"changes": {"threads": 5}},
                                "wireguard": {"file": "/tmp/routes.txt"}})
        self.assertIsNone(cfg.netbird)

    def test_bad_target(self):
        self.assert_error({"asns": ["AS1"]}, "target must be")
        self.assert_error({"target": "openvpn", "asns": ["AS1"]}, "target must be")

    def test_missing_netbird_keys(self):
        self.assert_error({"target": "netbird", "asns": ["AS1"]}, "missing netbird.")
        self.assert_error(self.with_netbird(exits=[]), "missing netbird.exits")
        self.assert_error(self.with_exits({"name": "ams", "groups": ["g"]}), "missing netbird.exits[0].peer_id")
        self.assert_error(self.with_exits({"name": "ams", "peer_id": "p"}), "missing netbird.exits[0].groups")
        self.assert_error(self.with_exits({"peer_id": "p", "groups": ["g"]}), "missing netbird.exits[0].name")

    def test_exit_names_and_peers_are_unique(self):
        self.assert_error(self.with_exits(self.EXIT, dict(self.EXIT, peer_id="p2")), "name 'ams' is used by more")
        self.assert_error(self.with_exits(self.EXIT, dict(self.EXIT, name="tur")), "peer_id 'p-ams' is used by more")

    def test_exit_name_format(self):
        for name in ("Ams", "a b", "-ams", "averyveryverylongname", "ams]"):
            self.assert_error(self.with_exits(dict(self.EXIT, name=name)), "must be 1-12 characters")
        for name in ("ams", "tur-1", "x_2", "7"):
            self.assertEqual(ars.parse_config(self.with_exits(dict(self.EXIT, name=name))).netbird.exits[0].name, name)

    def test_keys_of_the_old_layouts_are_reported(self):
        raw = dict(self.with_netbird(peer_id="p", threads=20, delete={"threads": 4},
                                     route={"groups": ["g1"], "metric": 5}),
                   route={"groups": ["g1"]})
        with self.assertLogs(ars.log, level="WARNING") as logs:
            cfg = ars.parse_config(raw)
        for key in ("route", "netbird.peer_id", "netbird.threads", "netbird.delete", "netbird.route.groups"):
            self.assertTrue(any(f"unknown key '{key}'" in line for line in logs.output), key)
        # ignored keys leave the safe sequential default in place
        self.assertEqual(cfg.netbird.changes.threads, 1)
        self.assertEqual(cfg.netbird.exits[0].metric, 5)

    def test_old_layout_without_exits_fails(self):
        raw = {"target": "netbird", "asns": ["AS1"],
               "netbird": {"api_url": "u", "token": "t", "peer_id": "p", "route": {"groups": ["g1"]}}}
        with self.assertLogs(ars.log, level="WARNING"):
            self.assert_error(raw, "missing netbird.exits")

    def test_unknown_key_inside_an_exit_is_a_warning_only(self):
        raw = self.with_exits(dict(self.EXIT, peer="amsnl2"))
        with self.assertLogs(ars.log, level="WARNING") as logs:
            ars.parse_config(raw)
        self.assertTrue(any("unknown key 'netbird.exits[0].peer'" in line for line in logs.output))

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

    def test_wireguard_needs_top_level_sources(self):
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
        self.assert_error(self.with_netbird(exits={"name": "ams"}), "netbird.exits must be a list of mappings")
        self.assert_error(self.with_netbird(exits=["ams"]), "netbird.exits must be a list of mappings")
        self.assert_error(self.with_exits(dict(self.EXIT, groups="g1")), "netbird.exits[0].groups must be a list")
        self.assert_error(self.with_exits(dict(self.EXIT, asns=["nope"])), "invalid ASN")
        self.assert_error(self.with_netbird(changes={"pause": -1}), "netbird.changes.pause must not be negative")
        self.assert_error(self.with_netbird(changes={"pause": "long"}), "netbird.changes.pause must be a number")

    def test_pause_variants(self):
        def pause(value):
            return ars.parse_config(self.with_netbird(changes={"pause": value})).netbird.changes.pause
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
        self.assertGreaterEqual(len(ars.parse_config(raw, "netbird").netbird.exits), 2)


class MainLogTest(unittest.TestCase):
    """Every run is framed by a "started" and a "finished" line."""

    def run_main(self, argv, run=None):
        original = ars.run
        if run is not None:
            ars.run = run
        try:
            with self.assertLogs(ars.log, level="INFO") as logs:
                exit_code = ars.main(argv)
        finally:
            ars.run = original
        return exit_code, logs.output

    def test_successful_run(self):
        exit_code, lines = self.run_main([], run=lambda args: False)
        self.assertEqual(exit_code, 0)
        self.assertEqual(lines[0], f"INFO:{ars.APP_NAME}:{ars.APP_NAME} {ars.__version__} started")
        self.assertRegex(lines[-1], rf"^INFO:{ars.APP_NAME}:{ars.APP_NAME} finished in \d+\.\ds: ok$")

    def test_dry_run_is_named_in_the_first_line(self):
        _, lines = self.run_main(["--dry-run"], run=lambda args: False)
        self.assertTrue(lines[0].endswith("started (dry-run)"))

    def test_failed_changes(self):
        exit_code, lines = self.run_main([], run=lambda args: True)
        self.assertEqual(exit_code, 1)
        self.assertRegex(lines[-1], r"^ERROR:.* finished in \d+\.\ds: some route changes failed$")

    def test_fatal_error(self):
        exit_code, lines = self.run_main(["--config", "/nonexistent/config.yaml"])
        self.assertEqual(exit_code, 1)
        self.assertTrue(lines[0].endswith("started"))
        self.assertIn("no config file found", lines[-2])
        self.assertRegex(lines[-1], r"^ERROR:.* finished in \d+\.\ds: failed$")

    def test_unexpected_exception_still_gets_the_closing_line(self):
        def boom(args):
            raise ValueError("bug")
        exit_code, lines = self.run_main([], run=boom)
        self.assertEqual(exit_code, 1)
        self.assertTrue(any("unexpected error" in line and "ValueError: bug" in line for line in lines))
        self.assertRegex(lines[-1], r"^ERROR:.* finished in \d+\.\ds: crashed$")


if __name__ == "__main__":
    unittest.main()
