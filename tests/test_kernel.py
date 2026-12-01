"""Tests against a real kernel, each in a network namespace of its own.

Everything in test_ifpeek.py stands a fake in for pyroute2, so it says what
ifpeek does with pyroute2's answers and nothing about whether pyroute2 still
gives them. Its 0.9 rewrite changed three things ifpeek leaned on (what a
socket's file descriptor means to select(), which tables get_default_routes()
reads, and whether any of it can run inside an event loop) and that suite passed
unchanged on both sides of it. These build real interfaces, addresses and routes
with `ip`, and ask ifpeek about them.

Each scenario is a short program run in a child process inside a new network
namespace, so nothing here touches the machine's own interfaces or needs root:
an unprivileged user namespace is enough (`unshare --user --map-root-user
--net`). Where those are not allowed the tests are skipped. Set
IFPEEK_KERNEL_TESTS=required to make that a failure instead, or
IFPEEK_KERNEL_TESTS=sudo to enter the namespace with passwordless `sudo -n`,
which is what the CI does: its runners restrict unprivileged user namespaces.
"""

import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import ifpeek

_ROOT = Path(ifpeek.__file__).resolve().parents[1]

# What every scenario starts with. `said()` is how it answers: one line of JSON.
_PRELUDE = f"""
import json, subprocess, sys
sys.path.insert(0, {str(_ROOT)!r})
import ifpeek

def sh(*commands):
    for command in commands:
        subprocess.run(command, shell=True, check=True, capture_output=True, text=True)

def ifindex(name):
    shown = subprocess.run(["ip", "-j", "link", "show", name], check=True, capture_output=True, text=True)
    return json.loads(shown.stdout)[0]["ifindex"]

def until_idle(events, ticks=2):
    # What a watch(timeout=...) yields until it has been idle `ticks` times in a row.
    seen, idle = [], 0
    while idle < ticks:
        event = next(events)
        if event is None:
            idle += 1
        else:
            idle = 0
            seen.append(event)
    return seen

def said(answer):
    print(json.dumps(answer))
"""


def _namespace_prefix():
    """The command that runs a program in a network namespace of its own."""
    if os.environ.get("IFPEEK_KERNEL_TESTS") == "sudo":
        # sudo starts from a clean environment, and an interpreter installed
        # outside the system's library path finds its own libpython through
        # LD_LIBRARY_PATH: what it needs to start at all is handed back to it.
        kept = [f"{name}={os.environ[name]}" for name in ("PATH", "LD_LIBRARY_PATH")
                if name in os.environ]
        return ["sudo", "-n", "env", *kept, "unshare", "--net"]
    return ["unshare", "--user", "--map-root-user", "--net"]


@pytest.fixture(scope="module")
def kernel():
    """Run a scenario in a fresh network namespace and return what it said."""
    prefix = _namespace_prefix()
    problem = None
    for tool in (prefix[0], "unshare", "ip"):
        if shutil.which(tool) is None:
            problem = f"`{tool}` is not installed"
            break
    else:
        # A veth pair is what the scenarios are built from, so that is the probe.
        probe = subprocess.run(
            [*prefix, "ip", "link", "add", "probe0", "type", "veth", "peer", "name", "probe1"],
            capture_output=True, text=True,
        )
        if probe.returncode != 0:
            problem = (probe.stderr.strip() or "it failed").splitlines()[-1]
    if problem is not None:
        reason = f"no network namespace to test in ({' '.join(prefix)}): {problem}"
        if os.environ.get("IFPEEK_KERNEL_TESTS"):
            pytest.fail(reason)
        pytest.skip(reason)

    def run(scenario, timeout=120):
        program = _PRELUDE + textwrap.dedent(scenario)
        # -B: under sudo this would otherwise leave root's bytecode in the tree.
        done = subprocess.run(
            [*prefix, sys.executable, "-B", "-c", program],
            capture_output=True, text=True, timeout=timeout,
        )
        assert done.returncode == 0, done.stderr[-2000:]
        return json.loads(done.stdout.splitlines()[-1])

    return run


# --- one interface among several ------------------------------------------------

def test_one_interface_is_read_among_several_and_each_kind_is_told_apart(kernel):
    # `lo` is the first link of every dump, so a test on `lo` alone passes even
    # when a getter reads the wrong link. These are read by name, among others.
    told = kernel("""
        sh("ip link set lo up",
           "ip link add va type veth peer name vb",
           "ip link set vb mtu 1400",
           "ip link add br0 type bridge",
           "ip link set va up")
        shown = json.loads(subprocess.run(["ip", "-j", "link", "show", "vb"],
                                          check=True, capture_output=True, text=True).stdout)[0]
        said({
            "mtu": [ifpeek.interface_mtu(name) for name in ("lo", "va", "vb", "br0", "nope0")],
            "type": [ifpeek.interface_type(name) for name in ("lo", "va", "br0", "nope0")],
            "state": [ifpeek.interface_operstate(name) for name in ("lo", "vb", "nope0")],
            "carrier": [ifpeek.interface_has_carrier(name) for name in ("lo", "vb", "nope0")],
            "mac": ifpeek.interface_mac_address("vb") == shown["address"],
            "counters": ifpeek.interface_stats("vb")._asdict(),
            "loopback": ifpeek.get_loopback_interface(),
            "ethernet": ifpeek.get_eth_interfaces(),
            "wifi": ifpeek.get_wifi_interfaces(),
        })
    """)
    assert told["mtu"] == [65536, 1500, 1400, 1500, None]
    assert told["type"] == ["loopback", "veth", "bridge", "unknown"]
    assert told["state"] == ["UNKNOWN", "DOWN", None]
    assert told["carrier"] == [True, False, None]
    assert told["mac"] is True
    assert set(told["counters"]) == set(ifpeek.InterfaceStats._fields)
    assert told["loopback"] == ["lo"]
    assert told["ethernet"] == [] and told["wifi"] == []  # a veth and a bridge are neither


# --- addresses --------------------------------------------------------------------

def test_a_point_to_point_address_is_the_local_one_not_the_peers(kernel):
    told = kernel("""
        sh("ip link add va type veth peer name vb", "ip link set va up", "ip link set vb up",
           "ip addr add 10.9.0.1 peer 10.9.0.2/32 dev va",
           "ip -6 addr add fd00:9::1 peer fd00:9::2/128 dev va nodad",
           "ip addr add 192.168.50.7/24 dev vb",
           "ip addr add 192.168.50.8/24 dev vb label vb:1")
        said({
            "p2p": ifpeek.interface_ipv4_addresses("va"),
            "p2p6": [a for a in ifpeek.interface_ipv6_addresses("va") if not a.startswith("fe80")],
            "plain": ifpeek.interface_ipv4_addresses("vb"),
            "nobody": ifpeek.interface_ipv4_addresses("nope0"),
        })
    """)
    assert told == {
        "p2p": ["10.9.0.1"],
        "p2p6": ["fd00:9::1"],
        "plain": ["192.168.50.7", "192.168.50.8"],
        "nobody": [],
    }


# --- the default route --------------------------------------------------------------

# name: (what is set up, [default_interface, default_gateway_ipv4, default_gateway_ipv6])
_DEFAULT_ROUTES = {
    "no default route at all": ([], [None, None, None]),
    "one, with a gateway": (
        ["ip route add default via 10.1.0.1 dev lan0 metric 600"],
        ["lan0", "10.1.0.1", None],
    ),
    "two: the lower metric is the one in use": (
        ["ip route add default via 10.1.0.1 dev lan0 metric 600",
         "ip route add default via 10.2.0.1 dev wan0 metric 100"],
        ["wan0", "10.2.0.1", None],
    ),
    # The route in use has no gateway. The spare's is not borrowed: gateway and
    # interface describe one route.
    "a route straight out of a device, as a VPN sets": (
        ["ip route add default dev vpn0 metric 50",
         "ip route add default via 10.1.0.1 dev lan0 metric 600"],
        ["vpn0", None, None],
    ),
    "a multipath route: its first next hop": (
        ["ip route add default nexthop via 10.1.0.1 dev lan0 weight 1 "
         "nexthop via 10.2.0.1 dev wan0 weight 1"],
        ["lan0", "10.1.0.1", None],
    ),
    # A second uplink in a table of its own, used only by packets from its own
    # address. pyroute2 0.9.7 lists every table's default routes, this one first.
    "another table's default route is not the default route": (
        ["ip route add default via 10.1.0.1 dev lan0",
         "ip route add default via 10.2.0.1 dev wan0 table 100",
         "ip rule add from 10.2.0.2 lookup 100"],
        ["lan0", "10.1.0.1", None],
    ),
    "IPv6 only": (
        ["ip -6 route add default via fd00:1::1 dev lan0"],
        ["lan0", None, "fd00:1::1"],
    ),
}


def test_the_default_route_is_the_main_tables_and_one_route_answers_everything(kernel):
    told = kernel(f"""
        cases = {json.dumps({name: commands for name, (commands, _) in _DEFAULT_ROUTES.items()})}
        sh("ip link set lo up")
        for number, name in enumerate(("lan", "wan", "vpn"), 1):
            sh(f"ip link add {{name}}0 type veth peer name {{name}}1",
               f"ip link set {{name}}0 up", f"ip link set {{name}}1 up",
               f"ip addr add 10.{{number}}.0.2/24 dev {{name}}0")
        sh("ip -6 addr add fd00:1::2/64 dev lan0 nodad")
        answers = {{}}
        for name, commands in cases.items():
            sh(*commands)
            answers[name] = [ifpeek.default_interface(), ifpeek.default_gateway_ipv4(),
                             ifpeek.default_gateway_ipv6()]
            # Back to no default route. Unchecked: most cases have no table 100
            # and no rule, and `ip` calls flushing what is not there a failure.
            for undo in ("ip route flush table main exact 0.0.0.0/0", "ip route flush table 100",
                         "ip -6 route flush exact ::/0", "ip rule del lookup 100"):
                subprocess.run(undo, shell=True, capture_output=True)
        said(answers)
    """)
    assert told == {name: expected for name, (_, expected) in _DEFAULT_ROUTES.items()}


# --- watch() ----------------------------------------------------------------------

def test_watch_with_a_timeout_hands_over_everything_the_kernel_sent(kernel):
    # The one that started this file. select() on a pyroute2 0.9 socket sees
    # only what pyroute2 has not yet moved into its own queue: of twelve
    # interfaces created at once six came out, and the rest one at a time, each
    # only when some later event arrived.
    told = kernel("""
        events = ifpeek.watch(timeout=0.3)
        sh(" && ".join(f"ip link add burst{n} type veth peer name peer{n}" for n in range(12)))
        first = until_idle(events)
        sh("ip link add later0 type veth peer name later1")
        second = until_idle(events)
        def created(seen, prefix):
            return sorted({e.interface for e in seen
                           if e.kind == "link" and e.action == "new" and e.interface.startswith(prefix)})
        said({"burst": len(created(first, "burst")), "late": created(first, "later"),
              "later": created(second, "later"), "stale": created(second, "burst")})
    """)
    assert told == {"burst": 12, "late": [], "later": ["later0", "later1"], "stale": []}


def test_watch_is_subscribed_by_the_call_not_by_the_first_iteration(kernel):
    told = kernel("""
        events = ifpeek.watch(timeout=0.3)
        sh("ip link add early0 type veth peer name early1")   # before anything was iterated
        first = next(events)
        quiet = next(ifpeek.watch(timeout=0.05))               # and a watch nothing happens to
        said([first is not None and first.interface, quiet])
    """)
    assert told[0] in ("early0", "early1") and told[1] is None


def test_watch_follows_an_interface_that_appears_after_it_began(kernel):
    # A dongle plugged in later. Its link and IPv4 address events came through
    # by name, and its IPv6 address and route events never did.
    told = kernel("""
        events = ifpeek.watch(interface="late0", timeout=0.3)
        sh("ip link add late0 type veth peer name late1",
           "ip link set late0 up", "ip link set late1 up",
           "ip addr add 10.5.0.2/24 dev late0",
           "ip -6 addr add fd00:5::2/64 dev late0 nodad",
           "ip route add 10.77.0.0/16 via 10.5.0.1 dev late0")
        seen = until_idle(events)
        index = ifindex("late0")
        said({
            "link": any(e.kind == "link" and e.interface == "late0" for e in seen),
            "inet": [e.detail["address"] for e in seen
                     if e.kind == "address" and e.detail["family"] == "inet"],
            "inet6": "fd00:5::2" in [e.detail["address"] for e in seen if e.kind == "address"],
            "routes": sum(e.kind == "route" and e.index == index for e in seen),
            "of others": sorted({e.interface for e in seen if e.interface not in (None, "late0")}),
            "other indexes": sorted({e.index for e in seen if e.index != index}),
        })
    """)
    assert told["link"] is True
    assert told["inet"] == ["10.5.0.2"] and told["inet6"] is True
    assert told["routes"] >= 1
    assert told["of others"] == [] and told["other indexes"] == []  # nothing of its peer's


def test_watch_follows_an_interface_that_is_removed_and_comes_back(kernel):
    told = kernel("""
        sh("ip link add back0 type veth peer name back1", "ip link set back0 up", "ip link set back1 up")
        before = ifindex("back0")
        events = ifpeek.watch(interface="back0", timeout=0.3)
        sh("ip link del back0",
           "ip link add back0 type veth peer name back1",
           "ip link set back0 up", "ip link set back1 up",
           "ip -6 addr add fd00:6::2/64 dev back0 nodad",
           "ip route add 10.78.0.0/16 dev back0")
        seen = until_idle(events)
        after = ifindex("back0")
        said({
            "renumbered": before != after,
            "gone": any(e.kind == "link" and e.action == "del" and e.index == before for e in seen),
            "back": any(e.kind == "link" and e.action == "new" and e.index == after for e in seen),
            "inet6": any(e.kind == "address" and e.index == after and e.detail["address"] == "fd00:6::2"
                         for e in seen),
            "route": any(e.kind == "route" and e.action == "new" and e.index == after for e in seen),
        })
    """)
    assert told == {"renumbered": True, "gone": True, "back": True, "inet6": True, "route": True}


def test_watch_reports_what_the_kernel_dropped_and_carries_on(kernel):
    # Three thousand addresses while nobody reads: far more than the socket
    # holds. That ended the generator with ENOBUFS and took what was still
    # queued with it. Now the loss is an event, and the stream goes on.
    told = kernel("""
        sh("ip link add d0 type veth peer name d1", "ip link set d0 up")
        events = ifpeek.watch(timeout=0.3)
        flood = "\\n".join(f"addr add 10.{a}.{b}.1/32 dev d0" for a in range(1, 13) for b in range(250))
        subprocess.run(["ip", "-batch", "-"], input=flood, check=True, capture_output=True, text=True)
        seen = until_idle(events)
        sh("ip link add after0 type veth peer name after1")
        later = until_idle(events)
        said({
            "lost": [[e.kind, e.action] for e in seen if e.kind == "overrun"],
            "read": sum(e.kind == "address" for e in seen),
            "after": any(e.kind == "link" and e.interface == "after0" for e in later),
        })
    """)
    assert told["lost"] and all(one == ["overrun", "lost"] for one in told["lost"])
    assert 0 < told["read"] < 3000  # what the socket still held was read, not thrown away
    assert told["after"] is True


# --- from inside an event loop -------------------------------------------------------

def test_everything_can_be_called_from_inside_a_running_event_loop(kernel):
    # pyroute2 0.9 cannot start its own loop in a thread that is running one:
    # "This event loop is already running", from every function that uses netlink.
    told = kernel("""
        import asyncio
        from ifpeek import scan

        sh("ip link set lo up", "ip link add va type veth peer name vb", "ip link set va up",
           "ip link set vb up", "ip addr add 10.1.0.2/24 dev va",
           "ip route add default via 10.1.0.1 dev va")

        async def main():
            return {
                "state": ifpeek.interface_operstate("lo"),
                "loopback": ifpeek.get_loopback_interface(),
                "addresses": ifpeek.interface_ipv4_addresses("va"),
                "default": [ifpeek.default_interface(), ifpeek.default_gateway_ipv4()],
                "essid": ifpeek.access_point_essid("va"),
                "signal": ifpeek.access_point_signal_dbm("va"),
                "scan cache": scan._kernel_scan_results("va"),
                "tick": next(ifpeek.watch(interface="va", timeout=0.05)),
            }

        said(asyncio.run(main()))
    """)
    assert told == {
        "state": "UNKNOWN",
        "loopback": ["lo"],
        "addresses": ["10.1.0.2"],
        "default": ["va", "10.1.0.1"],
        "essid": None,
        "signal": None,
        "scan cache": {},
        "tick": None,
    }
