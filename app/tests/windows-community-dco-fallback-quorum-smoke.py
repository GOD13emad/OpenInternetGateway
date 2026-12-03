#!/usr/bin/env python3
"""Offline DCO WFP fallback convergence regression; no Windows network changes.

Synthetic subprocess and route outcomes only. The actual kernel/WFP proof
is required separately by the disposable GitHub-hosted Windows CI job.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import sys

module_path = Path(__file__).with_name("windows-community-dco-fallback-wfp-qa.py")
spec = importlib.util.spec_from_file_location("oig_dco_wfp_convergence_offline", module_path)
module = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(module)
module.time.sleep = lambda _seconds: None
VPN_PUBLIC = "203.0.113.7"
PAIR = ("0.0.0.0/1", "128.0.0.0/1")


def scenario(outcomes, *, route_lost_at=None, child_lost_at=None,
             bad_initial_route=False):
    state = {"called": 0, "route": not bad_initial_route, "alive": True}
    def route_index(prefix):
        assert prefix in PAIR
        return [47] if state["route"] else [5]
    module.fullroute = SimpleNamespace(ROUTE_PAIR=PAIR, route_indices=route_index)
    child = SimpleNamespace(poll=lambda: None if state["alive"] else 1)

    def fake_probe(curl, target, timeout, source, diagnostic):
        assert (curl, target, timeout, source) == ("fake-curl", "198.51.100.5", 12, None)
        assert state["called"] < len(outcomes), "Unbounded convergence attempts"
        index = state["called"]
        state["called"] += 1
        value = outcomes[index]
        diagnostic["exitCode"] = 0 if value else 7
        if index == route_lost_at:
            state["route"] = False
        if index == child_lost_at:
            state["alive"] = False
        return VPN_PUBLIC if value else None

    module.curl_probe = fake_probe
    receipt = {}
    result = module.curl_probe_quorum(
        "fake-curl", "198.51.100.5", receipt,
        expected_index=47, process=child)
    assert 0 <= state["called"] <= 6
    assert len(receipt["attempts"]) == state["called"]
    return result, receipt


def main():
    recovered, report = scenario((False, False, True, True))
    assert recovered == VPN_PUBLIC and report["successCount"] == 2
    assert report["maxConsecutiveSuccesses"] == 2
    assert report["twoConsecutiveSuccesses"] and report["routeStable"]
    assert report["ownedProcessAlive"] and len(report["attempts"]) == 4

    healthy, report = scenario((True, True))
    assert healthy == VPN_PUBLIC and len(report["attempts"]) == 2

    sporadic, report = scenario((False, True, False, True, False, True))
    assert sporadic is None and report["successCount"] == 3
    assert report["maxConsecutiveSuccesses"] == 1
    assert not report["twoConsecutiveSuccesses"] and len(report["attempts"]) == 6

    broken, report = scenario((False,) * 6)
    assert broken is None and report["successCount"] == 0
    assert not report["twoConsecutiveSuccesses"] and len(report["attempts"]) == 6

    lost_route, report = scenario((True, True), route_lost_at=1)
    assert lost_route is None and report["routeStable"] is False
    assert not report["twoConsecutiveSuccesses"] and len(report["attempts"]) == 2

    lost_child, report = scenario((True, True), child_lost_at=1)
    assert lost_child is None and report["ownedProcessAlive"] is False
    assert not report["twoConsecutiveSuccesses"] and len(report["attempts"]) == 2

    missing_route, report = scenario((True, True), bad_initial_route=True)
    assert missing_route is None and report["routeStable"] is False
    assert report["attempts"] == []

    for index in (None, 0, True, -2, "47"):
        try:
            module.curl_probe_quorum("fake-curl", "198.51.100.5", {},
                                     expected_index=index, process=SimpleNamespace(poll=lambda: None))
        except RuntimeError as err:
            assert str(err) == "OWNED_DCO_QUORUM_GUARD_MISSING"
        else:
            raise AssertionError("Missing or malformed route owner admitted")
    print("OIG_DCO_WFP_BOUNDED_CONVERGENCE_OFFLINE_PASS",
          "TWO_CONSECUTIVE_REQUIRED", "ROUTE_AND_PROCESS_LOSS_REFUSED",
          "NO_REAL_NETWORK_ACTIONS")


if __name__ == "__main__":
    main()
