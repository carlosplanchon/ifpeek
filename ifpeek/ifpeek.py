#!/usr/bin/env python3

"""
Inspect Linux network interfaces, Wi-Fi state, routes, DNS, and network events from Python.
"""

from collections.abc import Callable, Iterator
from typing import Any, NamedTuple, ParamSpec, TypeVar

from asyncio import get_running_loop
from concurrent.futures import ThreadPoolExecutor
from errno import ENOBUFS
from functools import wraps
from select import select
from socket import AF_INET, AF_INET6, AF_NETLINK, NETLINK_ROUTE, SOCK_RAW, socket
from pathlib import Path
from time import monotonic, sleep

from pyroute2 import IPRoute
from pyroute2.iwutil import IW
from pyroute2.netlink.exceptions import NetlinkError
from pyroute2.netlink.rtnl import (
    RTMGRP_IPV4_IFADDR,
    RTMGRP_IPV4_ROUTE,
    RTMGRP_IPV6_IFADDR,
    RTMGRP_IPV6_ROUTE,
    RTMGRP_LINK,
)
from pyroute2.netlink.rtnl.marshal import MarshalRtnl

# ARPHRD interface hardware types (from linux/if_arp.h).
_ARPHRD_ETHER = 1
_ARPHRD_LOOPBACK = 772

# The routing table `ip route` shows, and the flag of a cached copy of a route
# rather than a route somebody configured (from linux/rtnetlink.h).
_RT_TABLE_MAIN = 254
_RTM_F_CLONED = 0x200

# Netlink multicast groups watch() subscribes to (link, address, route; no neighbour noise).
_WATCH_GROUPS = (
    RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR
    | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE
)

# Bytes read from the watch() socket at a time: more than any one notification.
_NETLINK_BUFFER = 65536

_P = ParamSpec("_P")
_R = TypeVar("_R")


def _outside_event_loops(function: Callable[_P, _R]) -> Callable[_P, _R]:
    """
    Make a helper that talks netlink through pyroute2 callable from anywhere, a
    running asyncio event loop included.

    pyroute2 0.9 runs its sockets on an event loop of its own, and Python will not
    run a second loop in a thread that is already running one: called from a
    coroutine, every function here raised "This event loop is already running".
    In that case, and only in that case, the call is made in a worker thread,
    which has no loop, and its result handed back. The caller still waits for as
    long as the call takes, which is what a synchronous call does anywhere.
    """
    @wraps(function)
    def call(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        try:
            get_running_loop()
        except RuntimeError:  # no loop running in this thread: the ordinary case
            return function(*args, **kwargs)
        with ThreadPoolExecutor(max_workers=1) as worker:
            return worker.submit(function, *args, **kwargs).result()
    return call


@_outside_event_loops
def __get_links() -> list[Any]:
    """ Return the link message of every interface (from pyroute2.IPRoute). """
    with IPRoute() as ipr:
        return list(ipr.get_links())


@_outside_event_loops
def __get_link(interface: str | None = None, index: int | None = None) -> Any:
    """
    Return the link message of one interface, by name or by index, or None.

    The kernel is asked for that one link. `get_links(ifname=...)` reads the
    same and is not the same: it dumps every link of the machine and throws all
    but one away, so on a host with two hundred interfaces a quarter of a second
    went into reading one MTU, and listing the Wi-Fi interfaces, which asked
    once per interface, took half a minute.
    """
    wanted = {"ifname": interface} if index is None else {"index": index}
    with IPRoute() as ipr:
        try:
            links = list(ipr.link("get", **wanted))
        except NetlinkError:
            # No such device, or a name the kernel will not take for one.
            return None
    return links[0] if links else None


def __is_wireless(interface: str) -> bool:
    """ True if `interface` is a wireless device (per sysfs). """
    return (
        Path(f"/sys/class/net/{interface}/wireless").exists()
        or Path(f"/sys/class/net/{interface}/phy80211").exists()
    )


def __link_type(link: Any, interface: str) -> str:
    """ Classify the link message of `interface`: see interface_type(). """
    linkinfo = link.get_attr("IFLA_LINKINFO")
    if linkinfo is not None:
        kind = linkinfo.get_attr("IFLA_INFO_KIND")
        if kind is not None:
            return kind
    if link["ifi_type"] == _ARPHRD_LOOPBACK:
        return "loopback"
    if link["ifi_type"] == _ARPHRD_ETHER:
        return "wifi" if __is_wireless(interface) else "ethernet"
    return "unknown"


def interface_type(interface: str) -> str:
    """
    Classify an interface: "loopback", "ethernet", "wifi", the kernel's kind for
    virtual interfaces ("bridge", "tun", "vlan", "bond", "wireguard", "veth", ...),
    or "unknown".

    :param interface: str: Network interface.

    """
    link = __get_link(interface)
    return __link_type(link, interface) if link is not None else "unknown"


def __interfaces_of_type(wanted: str) -> list[str]:
    """ The names of the interfaces of one type, classified from a single dump
    of the links rather than from one question to the kernel per interface. """
    names = []
    for link in __get_links():
        name = link.get_attr("IFLA_IFNAME")
        if __link_type(link, name) == wanted:
            names.append(name)
    return names


def get_loopback_interface() -> list[str]:
    """ Return a list of loopback interfaces (ideally one). """
    return __interfaces_of_type("loopback")


def get_eth_interfaces() -> list[str]:
    """ Return a list of ethernet interfaces (ideally one). """
    return __interfaces_of_type("ethernet")


def get_wifi_interfaces() -> list[str]:
    """ Return list of wifi interfaces (ideally one). """
    return __interfaces_of_type("wifi")


@_outside_event_loops
def __get_associated_station(interface: str) -> Any:
    """
    Return nl80211 station info for the AP `interface` is associated to, or None.

    In managed (client) mode the single station is the access point, so its MAC
    is the BSSID and its signal is the AP signal. Uses nl80211 via pyroute2:
    no external tools, no root.
    """
    ifindex = __get_interface_number(interface)
    if ifindex is None:
        return None
    try:
        with IW() as iw:
            for station in iw.get_stations(ifindex):
                return station
    except Exception:
        # Not wireless, not associated, or nl80211 unavailable.
        return None
    return None


@_outside_event_loops
def __winterface_name_to_device_dict(interface: str) -> Any:
    """ Return a dict containing device details (from pyroute2.IW), or None. """
    try:
        with IW() as iw:
            for device_dict in iw.list_dev():
                if device_dict.get_attr("NL80211_ATTR_IFNAME") == interface:
                    return device_dict
    except Exception:
        # nl80211 unavailable: a machine with no wireless stack loaded has no
        # such netlink family at all, and that is "not a Wi-Fi interface" here
        # as much as it is for the station the other getters ask about.
        return None
    return None


def __get_interface_number(interface: str) -> int | None:
    """ Return the interface number (from pyroute2.IPRoute). """
    link = __get_link(interface)
    return link["index"] if link is not None else None


def __get_interface_stats(interface: str) -> Any:
    """ Return the interface stats object (from pyroute2.IPRoute), or None. """
    link = __get_link(interface)
    if link is None:
        return None
    return link.get_attr("IFLA_STATS64") or link.get_attr("IFLA_STATS")


def interface_operstate(interface: str) -> str | None:
    """
    Get the operstate of an interface as reported by the kernel: "UP", "DOWN",
    "DORMANT" (e.g. a Wi-Fi association in progress), "LOWERLAYERDOWN",
    "NOTPRESENT", "TESTING" or "UNKNOWN". None if the interface does not exist.

    :param interface: str: Network interface.

    """
    link = __get_link(interface)
    return link.get_attr("IFLA_OPERSTATE") if link is not None else None


def interface_mac_address(interface: str) -> str | None:
    """
    Get the MAC address of an interface, or None if it cannot be resolved.

    :param interface: str: Network interface.

    """
    link = __get_link(interface)
    return link.get_attr("IFLA_ADDRESS") if link is not None else None


def interface_recv_bytes(interface: str) -> int | None:
    """
    Get the recv bytes of an interface, or None if it cannot be resolved.

    :param interface: str: Network interface.

    """
    stats = __get_interface_stats(interface)
    return stats["rx_bytes"] if stats is not None else None


def interface_sent_bytes(interface: str) -> int | None:
    """
    Get the sent bytes of an interface, or None if it cannot be resolved.

    :param interface: str: Network interface.

    """
    stats = __get_interface_stats(interface)
    return stats["tx_bytes"] if stats is not None else None


def interface_mtu(interface: str) -> int | None:
    """
    Get the MTU of an interface.

    :param interface: str: Network interface.

    """
    link = __get_link(interface)
    return link.get_attr("IFLA_MTU") if link is not None else None


def interface_has_carrier(interface: str) -> bool | None:
    """
    Whether an interface has a carrier (a physical link / association), or None.

    :param interface: str: Network interface.

    """
    link = __get_link(interface)
    if link is not None:
        carrier = link.get_attr("IFLA_CARRIER")
        if carrier is not None:
            return bool(carrier)
    return None


class InterfaceStats(NamedTuple):
    """ Cumulative traffic counters for an interface. """
    rx_bytes: int
    tx_bytes: int
    rx_packets: int
    tx_packets: int
    rx_errors: int
    tx_errors: int
    rx_dropped: int
    tx_dropped: int


# The sysfs roots rfkill is read from, named so tests can point them at a
# harmless tree instead of this machine's.
_SYSFS_NET = "/sys/class/net"
_SYSFS_RFKILL = "/sys/class/rfkill"


def __read_sysfs(path: Path) -> str | None:
    """ The contents of a sysfs file, stripped, or None if it cannot be read. """
    try:
        return path.read_text().strip()
    except OSError:
        return None


def interface_rfkill(interface: str) -> str | None:
    """
    Whether rfkill has the radio behind `interface` switched off: "hard", "soft",
    or None when nothing is blocking it or the kernel lists no switch for it.

    A soft block is software (an airplane-mode key, `rfkill block wifi`); a hard
    block is a physical switch or the firmware. Either way the radio transmits
    nothing and hears nothing, so a scan comes back empty, which is also what a
    room with no Wi-Fi in it looks like.

    This is deliberately not `interface_operstate` or `interface_has_carrier`.
    Both of those are about the association: a Wi-Fi interface carried around
    with no network joined reads DOWN, with no carrier, while its radio is on
    and hearing dozens of access points. Neither can tell a switched-off radio
    from an empty room. Only rfkill can.

    The switch belongs to the interface's phy, which sysfs links at
    `phy80211`. Some drivers do not expose it there, so a switch registered
    under the phy's own name is looked for as well.

    :param interface: str: Network interface.

    """
    phy = Path(f"{_SYSFS_NET}/{interface}/phy80211")
    switches = sorted(phy.glob("rfkill*"))
    if not switches:
        name = __read_sysfs(phy / "name")
        if name:
            switches = [
                switch
                for switch in sorted(Path(_SYSFS_RFKILL).glob("rfkill*"))
                if __read_sysfs(switch / "name") == name
            ]
    states = [
        (__read_sysfs(switch / "hard"), __read_sysfs(switch / "soft"))
        for switch in switches
    ]
    if any(hard == "1" for hard, _ in states):
        return "hard"
    if any(soft == "1" for _, soft in states):
        return "soft"
    return None


def interface_stats(interface: str) -> InterfaceStats | None:
    """
    Get the full traffic counters of an interface (bytes, packets, errors, dropped).

    :param interface: str: Network interface.

    """
    stats = __get_interface_stats(interface)
    if stats is None:
        return None
    return InterfaceStats(
        rx_bytes=stats["rx_bytes"], tx_bytes=stats["tx_bytes"],
        rx_packets=stats["rx_packets"], tx_packets=stats["tx_packets"],
        rx_errors=stats["rx_errors"], tx_errors=stats["tx_errors"],
        rx_dropped=stats["rx_dropped"], tx_dropped=stats["tx_dropped"],
    )


class InterfaceRate(NamedTuple):
    """ Throughput of an interface, in bytes per second. """
    rx_bytes_per_sec: float
    tx_bytes_per_sec: float


def interface_rate(interface: str, interval: float = 1.0) -> InterfaceRate | None:
    """
    Measure an interface's throughput over `interval` seconds (this blocks for that long).

    :param interface: str: Network interface.
    :param interval: float: Sampling window in seconds.

    """
    first = interface_stats(interface)
    start = monotonic()
    if first is None:
        return None
    sleep(interval)
    second = interface_stats(interface)
    elapsed = monotonic() - start
    if second is None or elapsed <= 0:
        return None
    return InterfaceRate(
        rx_bytes_per_sec=(second.rx_bytes - first.rx_bytes) / elapsed,
        tx_bytes_per_sec=(second.tx_bytes - first.tx_bytes) / elapsed,
    )


def access_point_essid(interface: str) -> str | None:
    """
    Get the AP ESSID.

    A name is up to 32 bytes of anything, and one that is not valid UTF-8 (an
    accented name written by an old router in Latin-1) comes back with the
    bytes that could not be read replaced, the way scan_access_points() names
    the same network, so the two can be compared.

    :param interface: str: Network interface.

    """
    device_dict = __winterface_name_to_device_dict(interface)
    if device_dict is not None:
        ssid = device_dict.get_attr("NL80211_ATTR_SSID")
        if isinstance(ssid, (bytes, bytearray)):
            # pyroute2 hands the raw bytes back when they do not decode.
            return bytes(ssid).decode("utf-8", "replace")
        return ssid
    return None


def access_point_signal_dbm(interface: str) -> int | None:
    """
    Get the AP signal strength in dBm (e.g. -30; closer to 0 is stronger).

    :param interface: str: Network interface.

    """
    station = __get_associated_station(interface)
    if station is not None:
        sta_info = station.get_attr("NL80211_ATTR_STA_INFO")
        if sta_info is not None:
            return sta_info.get_attr("NL80211_STA_INFO_SIGNAL")
    return None


def access_point_signal_percent(interface: str) -> int | None:
    """
    Get the AP signal as an approximate 0-100 percentage, derived from the dBm
    reading. Lossy convenience; prefer access_point_signal_dbm().

    :param interface: str: Network interface.

    """
    dbm = access_point_signal_dbm(interface)
    if dbm is None:
        return None
    # Heuristic: -100 dBm -> 0 %, -50 dBm (or stronger) -> 100 %.
    return min(max(2 * (dbm + 100), 0), 100)


def access_point_mac_address(interface: str) -> str | None:
    """
    Get the AP MAC (BSSID) of the access point `interface` is associated to.

    :param interface: str: Network interface.

    """
    station = __get_associated_station(interface)
    if station is not None:
        mac = station.get_attr("NL80211_ATTR_MAC")
        if mac is not None:
            return mac.lower()
    return None


def access_point_frequency(interface: str) -> int | None:
    """
    Get the frequency (MHz) of the access point `interface` is associated to, or None.

    :param interface: str: Network interface.

    """
    device_dict = __winterface_name_to_device_dict(interface)
    if device_dict is not None:
        return device_dict.get_attr("NL80211_ATTR_WIPHY_FREQ")
    return None


def access_point_bitrate(interface: str) -> float | None:
    """
    Get the current tx bitrate (Mbps) to the associated access point, or None.

    :param interface: str: Network interface.

    """
    station = __get_associated_station(interface)
    if station is not None:
        sta_info = station.get_attr("NL80211_ATTR_STA_INFO")
        if sta_info is not None:
            tx = sta_info.get_attr("NL80211_STA_INFO_TX_BITRATE")
            if tx is not None:
                rate = (tx.get_attr("NL80211_RATE_INFO_BITRATE32")
                        or tx.get_attr("NL80211_RATE_INFO_BITRATE"))
                if rate is not None:
                    return rate / 10  # units of 100 kbps -> Mbps
    return None


@_outside_event_loops
def __interface_addresses(interface: str, family: int) -> list[str]:
    """ Return the `family` addresses assigned to `interface`, matched by
    ifindex (IFA_LABEL is absent for IPv6, so the label cannot be relied on).

    The address is IFA_LOCAL where there is one. On an ordinary interface
    IFA_ADDRESS says the same thing; on a point-to-point one (PPP, many VPNs)
    it is the address of the other end, and reading it reported the peer's
    address as this machine's. """
    ifindex = __get_interface_number(interface)
    if ifindex is None:
        return []
    with IPRoute() as ipr:
        return [
            addr.get_attr("IFA_LOCAL") or addr.get_attr("IFA_ADDRESS")
            for addr in ipr.get_addr()
            if addr["index"] == ifindex and addr["family"] == family
        ]


def interface_ipv4_addresses(interface: str) -> list[str]:
    """
    Get the IPv4 addresses assigned to an interface. On a point-to-point
    interface these are its own addresses, not the ones at the other end.

    :param interface: str: Network interface.

    """
    return __interface_addresses(interface, AF_INET)


def interface_ipv6_addresses(interface: str) -> list[str]:
    """
    Get the IPv6 addresses assigned to an interface. On a point-to-point
    interface these are its own addresses, not the ones at the other end.

    :param interface: str: Network interface.

    """
    return __interface_addresses(interface, AF_INET6)


@_outside_event_loops
def __default_route(family: int) -> Any:
    """
    Return the default route of `family`: the one in the main routing table
    with the lowest metric, which is the one `ip route` lists first, or None.

    The table is checked here and not left to pyroute2: get_default_routes()
    answered with the main table's routes in 0.7 and answers with every table's
    in 0.9.7. A machine with a second uplink in a table of its own then reported
    that uplink as its default route while its packets left by the other one.
    Rules that send traffic to other tables (a VPN set up with policy routing)
    are not followed: this is the route the main table holds.
    """
    with IPRoute() as ipr:
        routes = [
            route
            for route in ipr.get_default_routes()
            if route["family"] == family
            and (route.get_attr("RTA_TABLE") or route.get("table")) in (None, _RT_TABLE_MAIN)
            and not (route.get("flags") or 0) & _RTM_F_CLONED
        ]
    return min(routes, key=lambda route: route.get_attr("RTA_PRIORITY") or 0, default=None)


def __next_hop(route: Any) -> tuple[str | None, int | None]:
    """ The gateway and the interface index of a route, either of them None when
    the route has none. A multipath route keeps them in its next hops instead,
    and the first of those is the one given. """
    if route is None:
        return None, None
    hops = route.get_attr("RTA_MULTIPATH")
    if hops:
        return hops[0].get_attr("RTA_GATEWAY"), hops[0].get("oif")
    return route.get_attr("RTA_GATEWAY"), route.get_attr("RTA_OIF")


def default_gateway_ipv4() -> str | None:
    """
    Get the IPv4 default gateway: the next hop of the default route in the main
    routing table, or None when there is no default route or it has no gateway
    (a route straight out of a device, as a VPN sets). With a multipath default
    route, the first of its next hops.
    """
    return __next_hop(__default_route(AF_INET))[0]


def default_gateway_ipv6() -> str | None:
    """
    Get the IPv6 default gateway: the next hop of the default route in the main
    routing table, or None when there is no default route or it has no gateway.
    With a multipath default route, the first of its next hops.
    """
    return __next_hop(__default_route(AF_INET6))[0]


def default_interface() -> str | None:
    """
    Name of the interface backing the default route (IPv4, else IPv6), or None.

    The same route default_gateway_ipv4() reads its gateway from, so the two
    always describe one route: the default route of the main routing table with
    the lowest metric.
    """
    for family in (AF_INET, AF_INET6):
        oif = __next_hop(__default_route(family))[1]
        if oif is not None:
            link = __get_link(index=oif)
            return link.get_attr("IFLA_IFNAME") if link is not None else None
    return None


class NetworkEvent(NamedTuple):
    """ A network change reported by the kernel via netlink. """
    kind: str                  # "link" | "address" | "route" | "overrun"
    action: str                # "new" | "del" ("lost" for an overrun)
    interface: str | None      # interface name (best-effort; None for routes)
    index: int                 # interface index (0 when not applicable)
    detail: dict[str, Any]     # kind-specific extras


def __to_network_event(msg) -> NetworkEvent | None:
    """ Translate a raw netlink message into a NetworkEvent, or None to skip it. """
    event = msg.get("event")
    if event in ("RTM_NEWLINK", "RTM_DELLINK"):
        return NetworkEvent(
            kind="link",
            action="del" if event == "RTM_DELLINK" else "new",
            interface=msg.get_attr("IFLA_IFNAME"),
            index=msg.get("index", 0),
            detail={"operstate": msg.get_attr("IFLA_OPERSTATE")},
        )
    if event in ("RTM_NEWADDR", "RTM_DELADDR"):
        return NetworkEvent(
            kind="address",
            action="del" if event == "RTM_DELADDR" else "new",
            interface=msg.get_attr("IFA_LABEL"),
            index=msg.get("index", 0),
            detail={
                # The interface's own address, not the far end's on a
                # point-to-point link: see __interface_addresses().
                "address": msg.get_attr("IFA_LOCAL") or msg.get_attr("IFA_ADDRESS"),
                "family": "inet6" if msg.get("family") == AF_INET6 else "inet",
            },
        )
    if event in ("RTM_NEWROUTE", "RTM_DELROUTE"):
        return NetworkEvent(
            kind="route",
            action="del" if event == "RTM_DELROUTE" else "new",
            interface=None,
            index=msg.get_attr("RTA_OIF") or 0,
            detail={
                "gateway": msg.get_attr("RTA_GATEWAY"),
                "dst_len": msg.get("dst_len", 0),
                "family": "inet6" if msg.get("family") == AF_INET6 else "inet",
            },
        )
    return None


def __event_matches(
    event: NetworkEvent, interface: str, ifindex: int | None
) -> bool:
    """ True if `event` belongs to `interface`. Matches by interface index when
    it could be resolved (route and IPv6 address events carry no interface
    name), falling back to the name carried by the event. """
    if event.interface == interface:
        return True
    return ifindex is not None and event.index == ifindex


def __watch(
    interface: str | None, timeout: float | None
) -> Iterator[NetworkEvent | None]:
    """ The generator behind watch(), which runs it as far as its first yield
    before handing it over: by then the socket is subscribed. """
    # A netlink socket of our own, read with recv(), and pyroute2 only to
    # decode what arrives. pyroute2 0.9 moves what it reads into a queue of its
    # own, where select() cannot see it: with a timeout, twelve interfaces
    # created at once came out as six, and each event after that released one
    # old one, so the stream ran further behind the more there was to report.
    sock = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)
    try:
        sock.bind((0, _WATCH_GROUPS))
        # Looked up after subscribing, so an interface that appears in between
        # is seen one way or the other.
        ifindex = __get_interface_number(interface) if interface is not None else None
        marshal = MarshalRtnl()
        yield None  # taken by watch() itself: subscribed, nothing read yet
        last_yield = monotonic()
        while True:
            if timeout is not None:
                # Counted from the last thing yielded, not from the last thing
                # read: see the end of the loop.
                remaining = max(0.0, timeout - (monotonic() - last_yield))
                if not select([sock], [], [], remaining)[0]:
                    yield None
                    last_yield = monotonic()
                    continue
            try:
                data = sock.recv(_NETLINK_BUFFER)
            except OSError as error:
                if error.errno != ENOBUFS:
                    raise
                # The kernel ran out of room for this socket and dropped
                # events, and says so on the next read. Which ones is not
                # known, so it is said and the stream goes on: what the socket
                # still holds is read after this.
                yield NetworkEvent("overrun", "lost", None, 0, {})
                last_yield = monotonic()
                continue
            for msg in marshal.parse(data):
                event = __to_network_event(msg)
                if event is None:
                    continue
                if interface is not None:
                    # A link event carrying the name says which index the name
                    # has now. Resolved once at the start, an interface that
                    # appeared later, or came back after being removed, never
                    # had its route and IPv6 address events matched.
                    named = event.kind == "link" and event.interface == interface
                    if named and event.action == "new":
                        ifindex = event.index
                    if not __event_matches(event, interface, ifindex):
                        continue
                    if named and event.action == "del":
                        ifindex = None
                yield event
                last_yield = monotonic()
            if timeout is not None and monotonic() - last_yield >= timeout:
                # What was read was not for this consumer, and its tick is due:
                # events of other interfaces must not keep it away, or a busy
                # machine would never let the periodic work run.
                yield None
                last_yield = monotonic()
    finally:
        sock.close()


def watch(
    interface: str | None = None,
    timeout: float | None = None,
) -> Iterator[NetworkEvent | None]:
    """
    Yield NetworkEvent objects as the kernel reports link / address / route changes.

    This blocks between events (it is a live monitor). The subscription is made
    by this call, not by the first iteration, so nothing that happens after it
    returns is missed. If `interface` is given, only that interface's events are
    yielded, matched by interface index, so route and IPv6 address events (which
    carry no interface name) are included; the index is followed through the
    link events, so the interface may appear after the watch began, or be
    removed and come back. If `timeout` is given, None is yielded whenever that
    many seconds pass without an event being yielded, so a caller can run
    periodic work (e.g. a health check) on the same thread. Uses netlink, no
    root.

    A consumer that falls far behind makes the kernel drop events for it. That
    is reported, not hidden: an event of kind "overrun" (action "lost") is
    yielded as soon as the kernel says so, the events it still held follow, the
    stream carries on, and whatever state is being tracked should be read again.

    :param interface: str: Limit to this interface (optional).
    :param timeout: float: Idle interval in seconds after which None is
        yielded (optional; without it, the iterator blocks until an event).

    """
    events = __watch(interface, timeout)
    next(events)
    return events


# systemd-resolved writes the real upstream servers to the /run file; plain
# /etc/resolv.conf may just be the 127.0.0.53 stub, so prefer /run and fall back.
_RESOLV_CONF_PATHS = (
    "/run/systemd/resolve/resolv.conf",
    "/etc/resolv.conf",
)


def dns_servers() -> list[str]:
    """
    Get the configured DNS nameservers.

    Prefers systemd-resolved's real upstream list, falling back to
    /etc/resolv.conf. Uses only the standard library.
    """
    for path in _RESOLV_CONF_PATHS:
        resolv = Path(path)
        if not resolv.exists():
            continue
        servers = []
        for line in resolv.read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                servers.append(parts[1])
        if servers:
            return servers
    return []
